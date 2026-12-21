import json
import os
import subprocess
import tempfile

import oci.client
import ocm
import structlog

import crypto_extension.sbom
import odg.extensions_cfg
import secret_mgmt
import syft

logger = structlog.get_logger(__name__)


def create_cbom(
    image: str | None = None,
    dir: str | None = None,
    sbom_path: str | None = None,
) -> dict:
    """
    Uses `cbomkit-theia` (https://github.com/cbomkit/cbomkit-theia) to create a CBOM document for the
    provided `image` OR local `dir`. If a path to a SBOM document is specified, the resulting CBOM
    will be an enriched version of this SBOM, otherwise it will be created from-scratch.
    """
    if not (bool(image) ^ bool(dir)):
        raise ValueError(f'exactly one of {image=} and {dir=} must be set')

    if image:
        cbom_cmd = [
            'cbomkit-theia',
            'image',
            image,
        ]
    else:
        cbom_cmd = [
            'cbomkit-theia',
            'dir',
            dir,
        ]

    if sbom_path:
        cbom_cmd.extend(['--bom', sbom_path])

    logger.info(f'run cmd "{" ".join(cbom_cmd)}"')
    try:
        # cbomkit-theia writes ~/.cbomkit-theia/config.yaml on every run; with
        # a read-only root filesystem (HOME points at the image layer) that
        # write fails and its error lands on stdout ahead of the JSON, so
        # point HOME at writable scratch for the subprocess
        with tempfile.TemporaryDirectory() as home_dir:
            cbom_raw = subprocess.run(
                cbom_cmd,
                check=True,
                capture_output=True,
                text=True,
                env=os.environ | {'HOME': home_dir},
            ).stdout
    except subprocess.CalledProcessError as e:
        e.add_note(f'{e.stdout=}')
        e.add_note(f'{e.stderr=}')
        raise

    return json.loads(cbom_raw)


def find_cbom_or_create(
    component: ocm.Component,
    resource: ocm.Resource,
    mapping: odg.extensions_cfg.CryptoMapping,
    oci_client: oci.client.Client,
    secret_factory: secret_mgmt.SecretFactory,
) -> dict:
    """
    Looks up an existing CBOM document (to be implemented once it is aligned on target picture) or
    creates a CBOM ad-hoc using `syft` and `cbomkit-theia`.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        file_path = os.path.join(tmp_dir, 'artefact')

        sbom_raw = syft.generate_raw_sbom_for_artefact(
            component=component,
            resource=resource,
            secret_factory=secret_factory,
            oci_client=oci_client,
            file_path=file_path,
            aws_secret_name=mapping.aws_secret_name,
        )

        # cbomkit-theia validates the (enriched) SBOM against the CycloneDX 1.6 schema
        sbom = json.loads(sbom_raw)
        crypto_extension.sbom.sanitize_sbom_licenses(sbom)

        sbom_path = os.path.join(tmp_dir, 'sbom')
        with open(sbom_path, 'w') as file:
            json.dump(sbom, file)

        return create_cbom(
            dir=file_path,
            sbom_path=sbom_path,
        )

    return cbom
