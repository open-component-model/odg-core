import base64
import collections.abc
import dataclasses
import hashlib
import io
import os
import tarfile
import tempfile
import time

import boto3
import botocore.config
import botocore.exceptions
import dacite
import oci.client
import oci.client_async
import oci.model
import ocm
import ocm.iter
import ocm.oci
import ocm.retrieve_async
import requests
import requests.exceptions
import structlog
import tarutil

import lookups
import odg.labels
import odg.model
import secret_mgmt
import secret_mgmt.aws
import secret_mgmt.http
import util

logger = structlog.get_logger(__name__)


def _fetch_blob_with_retries(
    fetch: collections.abc.Callable[[], collections.abc.Iterator[bytes]],
    name: str,
    size: int,
    digest: str | None = None,
    chunk_size: int = 65536,
    remaining_retries: int = 3,
) -> collections.abc.Generator[bytes, None, None]:
    tmp = tempfile.NamedTemporaryFile(delete=False)

    logger.debug(f'downloading blob {name} ({size / 1024 / 1024:.1f} MiB)')
    t0 = time.monotonic()

    try:
        try:
            hasher = hashlib.sha256()
            for chunk in fetch():
                tmp.write(chunk)
                hasher.update(chunk)
        except (
            botocore.exceptions.BotoCoreError,
            requests.exceptions.ChunkedEncodingError,
            requests.exceptions.ConnectionError,
        ):
            if remaining_retries == 0:
                raise

            backoff_s = 2 ** max(0, 3 - remaining_retries)
            logger.warning(
                f'download of {name} failed ({remaining_retries=}), retrying in {backoff_s}s...',
                exc_info=True,
            )
            time.sleep(backoff_s)
            yield from _fetch_blob_with_retries(
                fetch=fetch,
                name=name,
                size=size,
                digest=digest,
                chunk_size=chunk_size,
                remaining_retries=remaining_retries - 1,
            )
            return
        finally:
            tmp.close()

        download_s = time.monotonic() - t0
        actual_size = os.path.getsize(tmp.name)
        actual_digest = f'sha256:{hasher.hexdigest()}'
        logger.debug(
            f'downloaded blob {name} ({actual_digest}) ({actual_size / 1024 / 1024:.1f} MiB in '
            f'{download_s:.1f}s)',
        )

        if digest and actual_digest != digest:
            raise ValueError(f'digest mismatch for {name}: expected {digest}, got {actual_digest}')

        with open(tmp.name, 'rb') as f:
            while chunk := f.read(chunk_size):
                yield chunk
    finally:
        if os.path.exists(tmp.name):
            os.unlink(tmp.name)


@dataclasses.dataclass
class BlobDescriptor:
    content: collections.abc.Generator[bytes, None, None]
    size: int
    digest: str | None = None
    media_type: str | None = None
    name: str | None = None


def _iter_blob_descriptors_for_http(
    http_access: ocm.HTTPAccess,
    secret_factory: secret_mgmt.SecretFactory,
    chunk_size: int = 8192,
) -> collections.abc.Generator[BlobDescriptor, None, None]:
    verb = (http_access.verb or 'GET').upper()
    body = base64.b64decode(http_access.body) if http_access.body else None
    name = http_access.url.rstrip('/').rsplit('/', 1)[-1]

    # _last_response captures headers from the most recent request so callers can read
    # Content-Type and Content-Length without a separate probe request.
    _last_response: requests.Response | None = None

    def fetch() -> collections.abc.Iterator[bytes]:
        nonlocal _last_response
        headers = dict(http_access.header or {})
        basic_auth = None
        cert = None
        verify = True
        tls_tempfiles = []
        if http_cfg := secret_mgmt.http.find_cfg(
            secret_factory=secret_factory,
            url=http_access.url,
        ):
            basic_auth, auth_headers = http_cfg.auth_config()
            headers |= auth_headers
            cert, verify, tls_tempfiles = http_cfg.tls_config()

        try:
            res = requests.request(
                method=verb,
                url=http_access.url,
                headers=headers,
                data=body,
                auth=basic_auth,
                cert=cert,
                verify=verify,
                stream=True,
                allow_redirects=not http_access.noRedirect,
                timeout=(30, 300),
            )
        finally:
            for file in tls_tempfiles:
                os.unlink(file)

        res.raise_for_status()
        _last_response = res
        yield from res.iter_content(chunk_size=chunk_size)

    tmp = tempfile.NamedTemporaryFile(delete=False)
    tmp_path = tmp.name
    try:
        for chunk in _fetch_blob_with_retries(fetch=fetch, name=name, size=0):
            tmp.write(chunk)
        tmp.close()
    except Exception:
        tmp.close()
        os.unlink(tmp_path)
        raise

    res = _last_response
    media_type = (
        http_access.mediaType or res.headers.get('Content-Type') or 'application/octet-stream'
    )
    size = os.path.getsize(tmp_path)

    _tempfile_consumed = False

    def fetch_with_replay() -> collections.abc.Iterator[bytes]:
        nonlocal _tempfile_consumed
        if _tempfile_consumed:
            yield from fetch()
            return

        try:
            with open(tmp_path, 'rb') as f:
                while chunk := f.read(chunk_size):
                    yield chunk
        finally:
            _tempfile_consumed = True
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)

    yield BlobDescriptor(
        content=_fetch_blob_with_retries(
            fetch=fetch_with_replay,
            name=name,
            size=size,
        ),
        size=size,
        media_type=media_type,
        name=name,
    )


def _iter_blob_descriptors_for_manifest(
    image_reference: str | oci.model.OciImageReference,
    oci_client: oci.client.Client,
    chunk_size=tarfile.RECORDSIZE,
    include_config_blob=True,
    fallback_to_first_subimage_if_index=False,
) -> collections.abc.Generator[BlobDescriptor, None, None]:
    manifest = oci_client.manifest(
        image_reference=image_reference,
        accept=oci.model.MimeTypes.prefer_multiarch,
    )

    image_reference = oci.model.OciImageReference.to_image_ref(image_reference)

    if fallback_to_first_subimage_if_index and isinstance(manifest, oci.model.OciImageManifestList):
        logger.warning(
            f'image-index handling not fully implemented - will only scan first image, '
            f'{image_reference=}, {manifest.mediaType=}',
        )
        manifest_ref = manifest.manifests[0]
        manifest = oci_client.manifest(
            image_reference=f'{image_reference.ref_without_tag}@{manifest_ref.digest}',
        )

    blob_refs = manifest.blobs() if include_config_blob else manifest.layers

    if not include_config_blob:
        logger.debug('skipping config blob')

    for blob_ref in blob_refs:
        name = f'{blob_ref.digest}.tar'

        fetch = lambda digest=blob_ref.digest: oci_client.blob(
            image_reference=image_reference,
            digest=digest,
            stream=True,
        ).iter_content(chunk_size=chunk_size)

        yield BlobDescriptor(
            content=_fetch_blob_with_retries(
                fetch=fetch,
                name=name,
                size=blob_ref.size,
                digest=blob_ref.digest,
            ),
            size=blob_ref.size,
            digest=blob_ref.digest,
            media_type=blob_ref.mediaType,
            name=name,
        )


def _iter_blob_descriptors_for_local_blob(
    access: ocm.LocalBlobAccess,
    oci_client: oci.client.Client,
    image_reference: str = None,
) -> collections.abc.Generator[BlobDescriptor, None, None]:
    if access.globalAccess:
        image_reference = access.globalAccess.ref
        digest = access.globalAccess.digest
        size = access.globalAccess.size

    else:
        if not image_reference:
            raise ValueError('`image_reference` must not be empty to resolve local blob')

        digest = access.localReference.lower()
        size = access.size

    if not size:
        blob = oci_client.blob(
            image_reference=image_reference,
            digest=digest,
            stream=True,
        )

        if 'Content-Length' in blob.headers:
            size = int(blob.headers.get('Content-Length'))
        blob.close()  # we need a fresh connection to ensure we can retry it

    if not size:
        manifest = oci_client.manifest(
            image_reference=image_reference,
            accept=oci.model.MimeTypes.prefer_multiarch,
        )

        if isinstance(manifest, oci.model.OciImageManifestList):
            component_descriptor_manifest_digest = ocm.oci.find_component_descriptor_manifest_digest(
                index_manifest=manifest,
            )

            manifest = oci_client.manifest(
                image_reference=oci.model.OciImageReference(image_reference).with_tag(
                    tag=component_descriptor_manifest_digest,
                ),
            )

        for layer in manifest.layers:
            if layer.digest == digest:
                size = layer.size
                break
        else:
            raise ValueError('`size` must not be empty to stream local blob')

    fetch = lambda: oci_client.blob(
        image_reference=image_reference,
        digest=digest,
        stream=True,
    ).iter_content(chunk_size=4096)

    yield BlobDescriptor(
        content=_fetch_blob_with_retries(
            fetch=fetch,
            name=access.referenceName,
            size=size,
            digest=digest,
        ),
        size=size,
        digest=digest,
        media_type=access.mediaType,
        name=access.referenceName,
    )


def _iter_blob_descriptors_for_oci_blob(
    access: ocm.OciBlobAccess,
    oci_client: oci.client.Client,
    image_reference: str,
) -> collections.abc.Generator[BlobDescriptor, None, None]:
    digest = access.digest.lower()
    size = access.size
    name = f'{digest}.tar'

    fetch = lambda: oci_client.blob(
        image_reference=image_reference,
        digest=digest,
        stream=True,
    ).iter_content(chunk_size=4096)

    yield BlobDescriptor(
        content=_fetch_blob_with_retries(
            fetch=fetch,
            name=name,
            size=size,
            digest=digest,
        ),
        size=size,
        digest=digest,
        media_type=access.mediaType,
        name=name,
    )


def _iter_blob_descriptors_for_blob(
    access: ocm.LocalBlobAccess | ocm.OciBlobAccess,
    component: ocm.Component,
    oci_client: oci.client.Client,
) -> collections.abc.Generator[BlobDescriptor, None, None]:
    image_reference = component.current_ocm_repo.component_version_oci_ref(
        name=component.name,
        version=component.version,
    )

    if access.type is ocm.AccessType.LOCAL_BLOB:
        digest = access.localReference.lower()
    else:
        digest = access.digest.lower()

    if access.mediaType in (
        oci.model.OCI_IMAGE_INDEX_MIME,
        oci.model.OCI_MANIFEST_SCHEMA_V2_MIME,
        oci.model.DOCKER_MANIFEST_LIST_MIME,
        oci.model.DOCKER_MANIFEST_SCHEMA_V2_MIME,
    ):
        image_reference = oci.model.OciImageReference(image_reference).with_tag(digest)

        return _iter_blob_descriptors_for_manifest(
            image_reference=image_reference,
            oci_client=oci_client,
            include_config_blob=False,
            fallback_to_first_subimage_if_index=True,
        )

    if access.type is ocm.AccessType.LOCAL_BLOB:
        return _iter_blob_descriptors_for_local_blob(
            access=access,
            oci_client=oci_client,
            image_reference=image_reference,
        )
    else:
        return _iter_blob_descriptors_for_oci_blob(
            access=access,
            oci_client=oci_client,
            image_reference=image_reference,
        )


def _iter_blob_descriptors_for_s3(
    s3_access: ocm.S3Access | ocm.LegacyS3Access,
    secret_factory: secret_mgmt.SecretFactory,
    aws_secret_name: str | None = None,
    chunk_size: int = 8192,
) -> collections.abc.Generator[BlobDescriptor, None, None]:
    aws_secret = secret_mgmt.aws.find_cfg(
        secret_factory=secret_factory,
        secret_name=aws_secret_name,
    )
    if aws_secret:
        s3_client = aws_secret.session.client('s3')
    else:
        logger.info('no AWS credentials found, attempting anonymous auth')
        s3_client = boto3.Session().client(
            's3',
            config=botocore.config.Config(signature_version=botocore.UNSIGNED),
        )

    if isinstance(s3_access, ocm.LegacyS3Access):
        bucket = s3_access.bucketName
        key = s3_access.objectKey
    else:
        bucket = s3_access.bucket
        key = s3_access.key

    blob = s3_client.get_object(Bucket=bucket, Key=key)

    size = blob['ContentLength']
    name = f's3://{bucket}/{key}'
    initial_body = blob['Body']

    def fetch() -> collections.abc.Iterator[bytes]:
        nonlocal initial_body
        if initial_body is not None:
            body = initial_body
            initial_body = None
        else:
            body = s3_client.get_object(Bucket=bucket, Key=key)['Body']
        try:
            yield from body.iter_chunks(chunk_size=chunk_size)
        finally:
            body.close()

    yield BlobDescriptor(
        content=_fetch_blob_with_retries(
            fetch=fetch,
            name=name,
            size=size,
        ),
        size=size,
        media_type=s3_access.mediaType,
        name=name,
    )


def iter_blob_descriptors(
    component: ocm.Component,
    access: ocm.Access,
    oci_client: oci.client.Client,
    secret_factory: secret_mgmt.SecretFactory,
    aws_secret_name: str | None = None,
) -> collections.abc.Generator[BlobDescriptor, None, None]:
    lookups.ensure_allowlisted_oci_access(
        access=access,
        audit_component=component,
    )

    if access.type is ocm.AccessType.HTTP:
        return _iter_blob_descriptors_for_http(
            http_access=access,
            secret_factory=secret_factory,
        )

    elif access.type is ocm.AccessType.OCI_REGISTRY:
        access: ocm.OciAccess

        return _iter_blob_descriptors_for_manifest(
            image_reference=access.imageReference,
            oci_client=oci_client,
            include_config_blob=False,
            fallback_to_first_subimage_if_index=True,
        )

    elif access.type in (
        ocm.AccessType.S3,
        ocm.AccessType.S3_V2,
    ):
        return _iter_blob_descriptors_for_s3(
            s3_access=access,
            secret_factory=secret_factory,
            aws_secret_name=aws_secret_name,
        )

    elif access.type in (
        ocm.AccessType.LOCAL_BLOB,
        ocm.AccessType.OCI_BLOB,
    ):
        return _iter_blob_descriptors_for_blob(
            access=access,
            component=component,
            oci_client=oci_client,
        )

    else:
        raise RuntimeError(f'Unsupported access type: {access.type}')


def _identity_matches(identity: dict, resource: ocm.Resource) -> bool:
    if identity.get('name') != resource.name:
        return False
    if 'version' in identity and identity['version'] != resource.version:
        return False
    extra_keys = {k for k in identity if k not in ('name', 'version')}
    if extra_keys != set(resource.extraIdentity):
        return False
    return all(resource.extraIdentity.get(k) == identity[k] for k in extra_keys)


def iter_resources_referencing(
    component: ocm.Component,
    resource: ocm.Resource,
    resource_type: str | None = None,
) -> collections.abc.Generator[ocm.Resource, None, None]:
    for candidate in component.resources:
        if resource_type is not None and candidate.type != resource_type:
            continue
        raw_label = candidate.find_label(odg.labels.ArtifactReferencesLabel.name)
        if not raw_label:
            continue
        if raw_label.version != odg.labels.ArtifactReferencesLabel.version:
            logger.warning(
                f'Skipping candidate {candidate.name!r}: unsupported label version '
                f'{raw_label.version!r} (expected '
                f'{odg.labels.ArtifactReferencesLabel.version!r})',
            )
            continue
        label: odg.labels.ArtifactReferencesLabel = odg.labels.deserialise_label(raw_label)
        for entry in label.value:
            if _identity_matches(entry.identity, resource):
                yield candidate
                break


def is_tar_archive(
    blob_descriptor: BlobDescriptor,
    resource: ocm.Resource,
) -> bool:
    """
    Returns True if the blob should be treated as a tar archive, based on the media type of the blob
    descriptor (preferred) or the resource type (fallback).
    """
    if (media_type := blob_descriptor.media_type) and not util.media_type_supports(
        media_type=media_type,
        type='tar',
    ):
        return False

    if not media_type and not util.media_type_supports(resource.type, 'tar'):
        return False

    return True


def iter_tar_archive_contents(
    data: collections.abc.Iterator[bytes],
    tar_filter: collections.abc.Callable[[tarfile.TarInfo], tarfile.TarInfo | None] | None = None,
) -> collections.abc.Generator[tuple[str, io.BytesIO], None, None]:
    """
    Yields (name, fileobj) for each regular file in the tar archive read from `data`.

    `data` is consumed as a streaming iterator — it does not need to be seekable. Non-regular
    entries (directories, symlinks, hardlinks) are skipped. The optional `tar_filter` callback
    receives a TarInfo and should return it to include the entry or None to skip it.

    The yielded fileobj is only valid until the next iteration. Callers must fully read it
    before advancing the loop.
    """
    with tarfile.open(fileobj=tarutil.FilelikeProxy(data), mode='r|*') as tar_file:
        tar_file: tarfile.TarFile

        for tar_info in tar_file:
            if not tar_info.isfile():
                continue  # always filter out non regular files

            if tar_filter and not tar_filter(tar_info):
                continue

            yield tar_info.name, tar_file.extractfile(tar_info)


def extract_tar_archive_contents(
    data: collections.abc.Iterator[bytes],
    file_path: str,
    tar_filter: collections.abc.Callable[[tarfile.TarInfo], tarfile.TarInfo | None] | None = None,
    chunk_size: int = 65536,
):
    root = os.path.realpath(file_path)
    os.makedirs(root, exist_ok=True)

    for fname, file in iter_tar_archive_contents(
        data=data,
        tar_filter=tar_filter,
    ):
        dest = os.path.realpath(os.path.join(root, fname))

        if os.path.commonpath((root, dest)) != root:
            logger.warning(f'skipping tar member outside of destination: {fname=}')
            continue

        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, 'wb') as f:
            while chunk := file.read(chunk_size):
                f.write(chunk)


async def find_artefact_node_async(
    component_descriptor_lookup: ocm.retrieve_async.ComponentDescriptorLookupById,
    ocm_repository_lookup: ocm.OcmRepositoryLookup,
    artefact: odg.model.ComponentArtefactId,
    absent_ok: bool = False,
) -> ocm.iter.ResourceNode | ocm.iter.SourceNode | None:
    if not odg.model.is_ocm_artefact(artefact.artefact_kind):
        return None

    component = (
        await component_descriptor_lookup(
            ocm.ComponentIdentity(
                name=artefact.component_name,
                version=artefact.component_version,
            ),
            ocm_repository_lookup=ocm_repository_lookup,
            absent_ok=absent_ok,
        )
    ).component

    if not component:
        return None

    if artefact.artefact_kind is odg.model.ArtefactKind.RESOURCE:
        artefacts = component.resources
    elif artefact.artefact_kind is odg.model.ArtefactKind.SOURCE:
        artefacts = component.sources
    else:
        raise RuntimeError('this line should never be reached')

    for a in artefacts:
        if (a.name or artefact.artefact.artefact_name) and a.name != artefact.artefact.artefact_name:
            continue
        if (
            a.version or artefact.artefact.artefact_version
        ) and a.version != artefact.artefact.artefact_version:
            continue
        if (a.type or artefact.artefact.artefact_type) and a.type != artefact.artefact.artefact_type:
            continue
        if (
            odg.model.normalise_artefact_extra_id(a.extraIdentity)
            != artefact.artefact.normalised_artefact_extra_id
        ):
            continue

        # found artefact in component's artefacts
        if artefact.artefact_kind is odg.model.ArtefactKind.RESOURCE:
            return ocm.iter.ResourceNode(
                path=(ocm.iter.NodePathEntry(component),),
                resource=a,
            )
        elif artefact.artefact_kind is odg.model.ArtefactKind.SOURCE:
            return ocm.iter.SourceNode(
                path=(ocm.iter.NodePathEntry(component),),
                source=a,
            )
        else:
            raise RuntimeError('this line should never be reached')

    if not absent_ok:
        raise ValueError(f'could not find OCM node for {artefact=}')


def find_artefact_node(
    artefact_nodes: collections.abc.Sequence[ocm.iter.ArtefactNode],
    artefact_name: str = None,
    artefact_version: str = None,
    artefact_type: str = None,
    artefact_extra_id: dict = None,
    absent_ok: bool = False,
) -> ocm.iter.ArtefactNode | None:
    for artefact_node in artefact_nodes:
        if artefact_name is not None and artefact_node.artefact.name != artefact_name:
            continue

        if artefact_version is not None and artefact_node.artefact.version != artefact_version:
            continue

        if artefact_type is not None and artefact_node.artefact.type != artefact_type:
            continue

        if (
            artefact_extra_id is not None
            and odg.model.normalise_artefact_extra_id(artefact_node.artefact.extraIdentity)
            != odg.model.normalise_artefact_extra_id(artefact_extra_id)  # noqa: E501
        ):
            continue

        return artefact_node

    else:
        if absent_ok:
            return None

        raise ValueError(
            f'no ocm node found for {artefact_name=} {artefact_version=} \
                         {artefact_type=} {artefact_extra_id=}',
        )


async def raw_component_descriptor_from_oci_async(
    component_id: ocm.ComponentIdentity,
    ocm_repos: collections.abc.Iterable[ocm.OciOcmRepository | str],
    oci_client: oci.client_async.Client,
    absent_ok: bool = False,
) -> str | None:
    for ocm_repo in ocm_repos:
        if isinstance(ocm_repo, str):
            ocm_repo = ocm.OciOcmRepository(
                baseUrl=ocm_repo,
            )

        if not isinstance(ocm_repo, ocm.OciOcmRepository):
            raise NotImplementedError(ocm_repo)

        target_ref = ocm_repo.component_version_oci_ref(component_id)

        manifest = await oci_client.manifest(
            image_reference=target_ref,
            absent_ok=True,
            accept=f'{oci.model.OCI_MANIFEST_SCHEMA_V2_MIME}, {oci.model.OCI_IMAGE_INDEX_MIME}',
        )

        if not manifest:
            continue

        if manifest.mediaType == oci.model.OCI_IMAGE_INDEX_MIME:
            digest = ocm.oci.find_component_descriptor_manifest_digest(manifest)

            manifest = await oci_client.manifest(
                image_reference=oci.model.OciImageReference(target_ref).with_tag(digest),
                accept=oci.model.OCI_MANIFEST_SCHEMA_V2_MIME,
            )

        break
    else:
        if absent_ok:
            return None
        raise oci.model.OciImageNotFoundException

    try:
        cfg_blob = await oci_client.blob(
            image_reference=target_ref,
            digest=manifest.config.digest,
        )
        cfg_dict = await cfg_blob.json(content_type='application/octet-stream')
        cfg = dacite.from_dict(
            data_class=ocm.oci.ComponentDescriptorOciCfg,
            data=cfg_dict,
        )
        layer_digest = cfg.componentDescriptorLayer.digest
        layer_mimetype = cfg.componentDescriptorLayer.mediaType
    except Exception as e:
        logger.warning(
            f'Failed to parse or retrieve component-descriptor-cfg: {e=}. '
            'falling back to single-layer',
        )

        # by contract, there must be exactly one layer (tar w/ component-descriptor)
        if (layers_count := len(manifest.layers)) != 1:
            logger.warning(f'XXX unexpected amount of {layers_count=}')

        layer_digest = manifest.layers[0].digest
        layer_mimetype = manifest.layers[0].mediaType

    blob = await oci_client.blob(
        image_reference=target_ref,
        digest=layer_digest,
    )
    component_descriptor_blob = await blob.content.read()

    if '+tar' in layer_mimetype:
        try:
            with tarfile.open(fileobj=io.BytesIO(component_descriptor_blob), mode='r') as tf:
                component_descriptor_info = tf.getmember(ocm.oci.component_descriptor_fname)
                component_descriptor_blob = tf.extractfile(component_descriptor_info).read()
        except tarfile.ReadError as tre:
            tre.add_note(f'{component_id=}')
            raise tre

    return component_descriptor_blob.decode()
