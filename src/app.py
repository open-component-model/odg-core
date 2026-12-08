#!/usr/bin/env python3
import argparse
import asyncio
import concurrent.futures
import os
import tempfile

import aiohttp.web
import aiohttp_swagger3
import structlog

import artefacts
import blobstore.blob
import compliance_tests
import components
import consts
import deliverydb.cache_async
import dora
import features
import lookups
import metadata
import middleware.audit
import middleware.auth
import middleware.cors
import middleware.db_session
import middleware.errors
import middleware.metrics

import middleware.route_feature_check as rfc
import odg.logging_cfg
import odg.telemetry
import paths
import rescore.artefacts
import service_extensions
import special_component
import sprints

logger = structlog.get_logger(__name__)

# cache lives in tmp: workloads run with a read-only root filesystem, so the
# source tree (previous location) is not writable at runtime
#
default_cache_dir = os.path.join(tempfile.gettempdir(), 'odg-cache')


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument('--productive', action='store_true', default=False)
    parser.add_argument('--port', default=5000, type=int)
    parser.add_argument('--max-workers', default=4, type=int)
    parser.add_argument('--disable-auth', action='store_true', default=False)
    parser.add_argument(
        '--shortcut-auth',
        action='store_true',
        default=False,
        help='deprecated, use --disable-auth',
    )
    parser.add_argument(
        '--json-logs',
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            'emit structured JSON logs (default, for log pipelines); '
            'use --no-json-logs for human-readable console output (local dev)'
        ),
    )
    parser.add_argument('--delivery-db-url', default=None)
    parser.add_argument('--cache-dir', default=default_cache_dir)
    parser.add_argument(
        '--base-url',
        default=os.environ.get('BASE_URL'),
        help=(
            'public base URL of this service, used as the OIDC issuer; '
            'defaults to the BASE_URL env var, else http://localhost:<port>'
        ),
    )
    parser.add_argument(
        '--allow-origins',
        action='append',
        default=None,
        help=(
            'origin permitted to make credentialed cross-origin (CORS) requests, e.g. the '
            'delivery-dashboard URL; repeatable; defaults to the ALLOW_ORIGINS env var '
            '(comma-separated), else http://localhost:3000'
        ),
    )
    parser.add_argument(
        '--kubeconfig',
        help="""
            specify kubernetes cluster to interact with extensions (and logs); defaults
            to in-cluster service account token if not set
        """,
    )
    parser.add_argument(
        '--k8s-namespace',
        help='specify kubernetes cluster namespace to interact with extensions (and logs)',
    )
    parser.add_argument(
        '--log-level',
        choices=('DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'),
        default=os.environ.get('ODG_LOG_LEVEL', 'INFO').upper(),
        help='log level; CLI takes precedence over the ODG_LOG_LEVEL env var',
        type=str.upper,
    )

    return parser.parse_args()


def get_base_url(
    base_url: str | None,
    port: int | None = None,
) -> str:
    return base_url or f'http://localhost:{port}'


_LOCAL_DEV_ORIGIN = 'http://localhost:3000'


def get_allow_origins(
    allow_origins: list[str] | None,
) -> tuple[str, ...]:
    # CLI (--allow-origins, repeatable) takes precedence over the comma-separated
    # ALLOW_ORIGINS env var; localhost:3000 is always included for local dev
    if allow_origins:
        origins = set(allow_origins)
    elif env_value := os.environ.get('ALLOW_ORIGINS'):
        origins = {o.strip() for o in env_value.split(',') if o.strip()}
    else:
        origins = set()

    origins.add(_LOCAL_DEV_ORIGIN)
    return tuple(sorted(origins))


def add_app_context_vars(
    app: aiohttp.web.Application,
    parsed_arguments,
) -> aiohttp.web.Application:
    oci_client = lookups.semver_sanitising_oci_client_async()

    def db_url_callback() -> str | None:
        return parsed_arguments.delivery_db_url or middleware.db_session.incluster_db_url()

    component_descriptor_lookup = lookups.init_component_descriptor_lookup_async(
        cache_dir=parsed_arguments.cache_dir,
        db_url_callback=db_url_callback,
        oci_client=oci_client,
    )

    github_api_lookup = lookups.github_api_lookup()
    github_repo_lookup = lookups.github_repo_lookup(github_api_lookup)

    cluster_access_feature = features.get_feature(features.FeatureClusterAccess)
    if cluster_access_feature.state is features.FeatureStates.AVAILABLE:
        cluster_access_feature: features.FeatureClusterAccess

        kubernetes_api = cluster_access_feature.get_kubernetes_api()
        namespace = cluster_access_feature.get_namespace()
    else:
        kubernetes_api = None
        namespace = None

    base_url = get_base_url(
        base_url=parsed_arguments.base_url,
        port=parsed_arguments.port,
    )

    app[consts.APP_BASE_URL] = base_url
    app[consts.APP_ALLOW_ORIGINS] = get_allow_origins(parsed_arguments.allow_origins)
    app[consts.APP_COMPONENT_DESCRIPTOR_LOOKUP] = component_descriptor_lookup
    app[consts.APP_GITHUB_API_LOOKUP] = github_api_lookup
    app[consts.APP_GITHUB_REPO_LOOKUP] = github_repo_lookup
    app[consts.APP_KUBERNETES_API] = kubernetes_api
    app[consts.APP_NAMESPACE] = namespace
    app[consts.APP_OCI_CLIENT] = oci_client

    return app


@middleware.auth.noauth
class Ready(aiohttp.web.View):
    async def get(self):
        """
        ---
        description: This endpoint allows to test that the service is up and running.
        tags:
        - Health check
        responses:
          "200":
            description: Service is up and running
        """
        return aiohttp.web.Response()


def add_routes(
    swagger: aiohttp_swagger3.SwaggerDocs,
) -> aiohttp_swagger3.SwaggerDocs:
    swagger.add_view(
        path='/ready',
        handler=Ready,
    )

    swagger.add_view(
        path='/features',
        handler=features.Features,
    )

    # dedicated route instead of `/features` route to allow unauthorised retrieval (-> login page)
    swagger.add_view(
        path='/profiles',
        handler=features.Profiles,
    )

    swagger.add_view(
        path='/ocm/artefacts/blob',
        handler=artefacts.ArtefactBlob,
    )

    swagger.add_view(
        path='/artefacts/metadata',
        handler=metadata.ArtefactMetadata,
    )
    swagger.add_view(
        path='/artefacts/metadata/query',
        handler=metadata.ArtefactMetadataQuery,
    )

    swagger.add_view(
        path='/components/upgrade-prs',
        handler=components.UpgradePRs,
    )

    swagger.add_view(
        path='/components/diff',
        handler=components.ComponentDescriptorDiff,
    )

    swagger.add_view(
        path='/special-component/current-dependencies',
        handler=special_component.CurrentDependencies,
    )

    swagger.add_view(
        path='/components/tests',
        handler=compliance_tests.DownloadTestResults,
    )

    swagger.add_view(
        path='/components/compliance-summary',
        handler=components.ComplianceSummary,
    )

    swagger.add_view(
        path='/components/sbom',
        handler=components.DownloadSBOM,
    )

    swagger.add_view(
        path='/delivery/sprint-infos',
        handler=sprints.SprintInfos,
    )
    swagger.add_view(
        path='/delivery/sprint-infos/current',
        handler=sprints.SprintInfosCurrent,
    )

    swagger.add_view(
        path='/auth',
        handler=middleware.auth.OAuthLogin,
    )
    swagger.add_view(
        path='/auth/refresh',
        handler=middleware.auth.OAuthRefresh,
    )
    swagger.add_view(
        path='/auth/logout',
        handler=middleware.auth.OAuthLogout,
    )
    swagger.add_view(
        path='/auth/configs',
        handler=middleware.auth.OAuthCfgs,
    )
    swagger.add_view(
        path='/auth/rbac',
        handler=middleware.auth.Rbac,
    )
    swagger.add_view(
        path='/auth/user',
        handler=middleware.auth.User,
    )

    # endpoint according to OpenID provider configuration request
    # https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationRequest
    swagger.add_view(
        path='/.well-known/openid-configuration',
        handler=middleware.auth.OpenIDCfg,
    )
    swagger.add_view(
        path='/openid/v1/jwks',
        handler=middleware.auth.OpenIDJwks,
    )

    swagger.add_view(
        path='/ocm/component',
        handler=components.Component,
    )
    swagger.add_view(
        path='/ocm/component/versions',
        handler=components.GreatestComponentVersions,
    )
    swagger.add_view(
        path='/ocm/component/dependencies',
        handler=components.ComponentDependencies,
    )
    swagger.add_view(
        path='/ocm/component/responsibles',
        handler=components.ComponentResponsibles,
    )
    swagger.add_view(
        path='/rescore',
        handler=rescore.artefacts.Rescore,
    )

    swagger.add_view(
        path='/service-extensions',
        handler=service_extensions.ServiceExtensions,
    )
    swagger.add_view(
        path='/service-extensions/container-statuses',
        handler=service_extensions.ContainerStatuses,
    )
    swagger.add_view(
        path='/service-extensions/backlog-items',
        handler=service_extensions.BacklogItems,
    )
    swagger.add_view(
        path='/service-extensions/runtime-artefacts',
        handler=service_extensions.RuntimeArtefacts,
    )
    swagger.add_view(
        path='/dora/dora-metrics',
        handler=dora.DoraMetrics,
    )
    swagger.add_view(
        path='/cache',
        handler=deliverydb.cache_async.DeliveryDBCache,
    )
    swagger.add_view(
        path='/artefacts/metadata/query-attributes',
        handler=metadata.ArtefactMetadataQueryAttributes,
    )
    swagger.add_view(
        path='/artefacts/metadata/query/by-search-expression',
        handler=metadata.ArtefactMetadataQueryBySearchExpression,
    )

    swagger.add_view(
        path='/blob',
        handler=blobstore.blob.Blob,
    )
    return swagger


async def initialise_app():
    parsed_arguments = parse_args()

    # configure here, not in `run_app`: `adev runserver` (make run) only calls this factory
    odg.logging_cfg.configure_logging(
        log_level=parsed_arguments.log_level,
        json_logs=parsed_arguments.json_logs,
    )
    # before `aiohttp.web.Application(...)` — instrumentation patches Application.__init__
    odg.telemetry.configure_telemetry()

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=parsed_arguments.max_workers)
    loop = asyncio.get_running_loop()
    loop.set_default_executor(executor)

    if parsed_arguments.shortcut_auth:
        logger.warning('--shortcut-auth is deprecated, use --disable-auth instead')

    if parsed_arguments.disable_auth or parsed_arguments.shortcut_auth:
        default_auth = middleware.auth.AuthType.NONE
    else:
        default_auth = middleware.auth.AuthType.BEARER

    # list, not tuple: opentelemetry.instrumentation.aiohttp_server
    # (patched into Application.__init__ by configure_telemetry) prepends its
    # middleware via middlewares.insert(0, ...) and fails on tuples
    middlewares = [
        middleware.cors.cors_middleware(),
        middleware.errors.errors_middleware(),
        # registered before the auth middleware so auth rejections (401/403) are also audited
        middleware.audit.audit_middleware(),
        middleware.auth.auth_middleware(default_auth=default_auth),
        middleware.db_session.db_session_middleware(db_url=parsed_arguments.delivery_db_url),
        rfc.feature_check_middleware(),
    ]

    await features.init_features(parsed_arguments)

    if available_features := tuple(
        f for f in features.feature_cfgs if f.state is features.FeatureStates.AVAILABLE
    ):
        logger.info(
            f'The following feature{"s are" if len(available_features) != 1 else " is"} '
            f'active: {", ".join(sorted(f.name for f in available_features))}',
        )

    if unavailable_features := tuple(
        f for f in features.feature_cfgs if f.state is features.FeatureStates.UNAVAILABLE
    ):
        logger.info(
            f'The following feature{"s are" if len(unavailable_features) != 1 else " is"} '
            f'inactive: {", ".join(sorted(f.name for f in unavailable_features))}',
        )

    app = aiohttp.web.Application(
        middlewares=middlewares,
        client_max_size=0,
    )
    # Register on_response_prepare signal handler for CORS headers
    # This ensures CORS headers are added before StreamResponse.prepare() is called
    app.on_response_prepare.append(middleware.cors._on_response_prepare_handler)
    app = middleware.metrics.add_http_metrics_middleware(app=app)

    app = add_app_context_vars(
        app=app,
        parsed_arguments=parsed_arguments,
    )

    swagger = aiohttp_swagger3.SwaggerDocs(
        app,
        swagger_ui_settings=aiohttp_swagger3.SwaggerUiSettings(path='/api/v1/doc'),
        components=paths.swagger_path,
        info=aiohttp_swagger3.SwaggerInfo(
            title='Delivery-Service by Gardener CICD',
            version='1.0.0',
            description='API definition',
        ),
        validate=False,  # disabled due to recursive $ref in ComponentArtefactId (valid in OAS 3.0)
    )

    swagger = add_routes(
        swagger=swagger,
    )

    return app


async def run_app():
    parsed_arguments = parse_args()

    port = parsed_arguments.port

    app = await initialise_app()

    if parsed_arguments.productive:
        host = '0.0.0.0'

    else:
        host = '127.0.0.1'
        logger.info(f'running in development mode, listening at http://{host}:{port}')

    runner = aiohttp.web.AppRunner(
        app=app,
        access_log_class=odg.logging_cfg.aiohttp_access_logger_class(
            # do not log query parameters of auth endpoints (stale clients may still
            # send credentials as query params; even rejected requests get access-logged)
            masked_query_path_prefixes=('/auth',),
            # suppress successful probe + scrape requests to keep log volume low
            quiet_path_prefixes=('/healthz', '/metrics', '/ready', '/favicon.ico'),
        ),
    )
    await runner.setup()
    await aiohttp.web.TCPSite(
        runner=runner,
        host=host,
        port=port,
    ).start()

    await asyncio.Event().wait()


if __name__ == '__main__':
    asyncio.run(run_app())
else:
    app = initialise_app
