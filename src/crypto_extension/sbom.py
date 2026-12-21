import structlog

import crypto_extension.cyclonedx_spdx

logger = structlog.get_logger(__name__)


def sanitize_sbom_licenses(
    sbom: dict,
) -> None:
    """
    Makes the license ids of the passed `syft` CycloneDX 1.6 `sbom` valid in-place, so that it passes
    the schema validation of `cbomkit-theia` (>= 1.3.0).

    `syft` uses a newer SPDX license list than the one CycloneDX 1.6 is bound to (e.g. `SMAIL-GPL`,
    `Artistic-dist`), which the schema rejects for `license.id`. Such ids are moved to `license.name`
    (which accepts arbitrary strings), so the information is retained.
    """
    moved_license_ids: set[str] = set()

    # `syft` only emits licenses on the (flat) `components`
    for component in sbom.get('components', []):
        for license_choice in component.get('licenses', []):
            # choices which are SPDX expressions do not have a `license`
            license_info = license_choice.get('license', {})

            if not (license_id := license_info.get('id')):
                continue

            if license_id in crypto_extension.cyclonedx_spdx.CYCLONEDX_1_6_SPDX_LICENSE_IDS:
                continue

            del license_info['id']
            license_info.setdefault('name', license_id)
            moved_license_ids.add(license_id)

    if moved_license_ids:
        logger.info(
            'moved license ids unknown to CycloneDX 1.6 to license name',
            license_ids=sorted(moved_license_ids),
        )
