import collections
import collections.abc
import copy
import datetime
import re
import urllib.parse

import ocm.iter
import meteorjson as orjson

import consts
import odg.cvss
import odg.findings
import odg.labels
import odg.model
import rescore.model
import sprints.model as sm
import util


def _finding_group_key(
    finding: odg.model.ArtefactMetadata,
) -> tuple:
    finding_type = finding.meta.type

    if finding.meta.type == odg.model.Datatype.VULNERABILITY_FINDING:
        return (
            finding_type,
            finding.data.cve,
            finding.data.package_name,
        )

    elif finding.meta.type == odg.model.Datatype.LICENSE_FINDING:
        return (
            finding_type,
            finding.data.license.name,
            finding.data.package_name,
        )

    elif finding.meta.type == odg.model.Datatype.IP_FINDING:
        return (
            finding_type,
            finding.data.package_name,
            tuple(sorted(finding.data.labels)),
        )

    return (
        finding_type,
        finding.data.key,
    )


def _rescoring_group_key(
    rescoring: odg.model.ArtefactMetadata,
) -> tuple:
    rescoring_type = rescoring.data.referenced_type

    if rescoring_type == odg.model.Datatype.VULNERABILITY_FINDING:
        return (
            rescoring_type,
            rescoring.data.finding.cve,
            rescoring.data.finding.package_name,
        )

    elif rescoring_type == odg.model.Datatype.LICENSE_FINDING:
        return (
            rescoring_type,
            rescoring.data.finding.license.name,
            rescoring.data.finding.package_name,
        )

    elif rescoring_type == odg.model.Datatype.IP_FINDING:
        return (
            rescoring_type,
            rescoring.data.finding.package_name,
            tuple(sorted(rescoring.data.finding.labels)),
        )

    return (
        rescoring_type,
        rescoring.data.finding.key,
    )


def _iter_rescorings_for_finding(
    finding: odg.model.ArtefactMetadata,
    grouped_rescorings: dict[tuple, list[odg.model.ArtefactMetadata]],
) -> collections.abc.Generator[odg.model.ArtefactMetadata, None, None]:
    normalised_finding_extra_identity = odg.model.normalise_artefact_extra_id(
        artefact_extra_id=finding.artefact.artefact.artefact_extra_id,
        omit_version=True,
    )

    for rescoring in grouped_rescorings.get(_finding_group_key(finding), []):
        if (
            rescoring.artefact.component_name
            and rescoring.artefact.component_name != finding.artefact.component_name
        ):
            continue

        if (
            rescoring.artefact.component_version
            and finding.artefact.component_version
            and rescoring.artefact.component_version != finding.artefact.component_version
        ):
            continue

        if (
            rescoring.artefact.artefact
            and rescoring.artefact.artefact.artefact_name
            and rescoring.artefact.artefact.artefact_name != finding.artefact.artefact.artefact_name
        ):
            continue

        if (
            rescoring.artefact.artefact
            and rescoring.artefact.artefact.artefact_version
            and rescoring.artefact.artefact.artefact_version
            != finding.artefact.artefact.artefact_version
        ):
            continue

        if (
            rescoring.artefact.artefact
            and rescoring.artefact.artefact.artefact_extra_id
            and odg.model.normalise_artefact_extra_id(
                artefact_extra_id=rescoring.artefact.artefact.artefact_extra_id,
                omit_version=True,
            )
            != normalised_finding_extra_identity
        ):
            continue

        yield rescoring


def rescorings_for_finding_by_specificity(
    finding: odg.model.ArtefactMetadata,
    grouped_rescorings: dict[tuple, list[odg.model.ArtefactMetadata]],
) -> tuple[odg.model.ArtefactMetadata]:
    """
    Returns all rescorings of `grouped_rescorings` which match the given `finding`. If multiple
    rescorings match the finding, they are ordered based on their creation date.
    """
    rescorings_for_finding = _iter_rescorings_for_finding(
        finding=finding,
        grouped_rescorings=grouped_rescorings,
    )

    return tuple(
        sorted(
            rescorings_for_finding,
            key=lambda rescoring: util.normalise_date(rescoring.meta.creation_date),
            reverse=True,
        ),
    )


def group_rescorings(
    rescorings: collections.abc.Iterable[odg.model.ArtefactMetadata],
) -> dict[tuple, list[odg.model.ArtefactMetadata]]:
    grouped_rescorings: dict[tuple, list[odg.model.ArtefactMetadata]] = collections.defaultdict(list)

    for rescoring in rescorings:
        grouped_rescorings[_rescoring_group_key(rescoring)].append(rescoring)

    return grouped_rescorings


def _scoped_artefact_id(
    artefact_id: odg.model.LocalArtefactId | None,
    scope: odg.model.ArtefactMetadataSpecificity,
) -> odg.model.LocalArtefactId:
    if not artefact_id:
        return odg.model.LocalArtefactId()

    artefact_id = copy.deepcopy(artefact_id)

    if scope <= odg.model.ArtefactMetadataSpecificity.GLOBAL:
        pass

    if scope <= odg.model.ArtefactMetadataSpecificity.COMPONENT:
        artefact_id.artefact_name = None
        artefact_id.artefact_type = None
        artefact_id.artefact_extra_id = {}

    if scope <= odg.model.ArtefactMetadataSpecificity.ARTEFACT:
        artefact_id.artefact_version = None

        if 'version' in artefact_id.artefact_extra_id:
            del artefact_id.artefact_extra_id['version']

    if scope <= odg.model.ArtefactMetadataSpecificity.SINGLE:
        pass

    return artefact_id


def scoped_component_artefact_id(
    component_artefact_id: odg.model.ComponentArtefactId,
    scope: odg.model.ArtefactMetadataSpecificity,
) -> odg.model.ComponentArtefactId:
    component_artefact_id = copy.deepcopy(component_artefact_id)

    if scope <= odg.model.ArtefactMetadataSpecificity.GLOBAL:
        component_artefact_id.component_name = None

    if scope <= odg.model.ArtefactMetadataSpecificity.COMPONENT:
        component_artefact_id.artefact_kind = None

    if scope <= odg.model.ArtefactMetadataSpecificity.ARTEFACT:
        component_artefact_id.component_version = None

    if scope <= odg.model.ArtefactMetadataSpecificity.SINGLE:
        pass

    component_artefact_id.artefact = _scoped_artefact_id(
        artefact_id=component_artefact_id.artefact,
        scope=scope,
    )

    return component_artefact_id


def find_cve_categorisation(
    artefact_node: ocm.iter.Node | ocm.iter.ArtefactNode,
) -> odg.cvss.CveCategorisation | None:
    for name in odg.labels.get_label_names_with_aliases(odg.labels.RiskProfileLabel):
        if label := artefact_node.artefact.find_label(name):
            return odg.labels.deserialise_label(label).value

    for name in odg.labels.get_label_names_with_aliases(odg.labels.RiskProfileLabel):
        if label := artefact_node.component.find_label(name):
            return odg.labels.deserialise_label(label).value

    return None


def matching_rescore_rules(
    rescoring_rules: collections.abc.Iterable[rescore.model.CveRescoringRule],
    categorisation: odg.cvss.CveCategorisation,
    cvss: odg.cvss.CVSSV3 | dict,
) -> collections.abc.Generator[rescore.model.CveRescoringRule, None, None]:
    for rescoring_rule in rescoring_rules:
        if not rescoring_rule.matches_categorisation(categorisation):
            continue
        if not rescoring_rule.matches_cvss(cvss):
            continue

        yield rescoring_rule


def rescore_finding(
    finding_cfg: odg.findings.Finding,
    current_categorisation: odg.findings.FindingCategorisation,
    rescoring_rules: collections.abc.Iterable[rescore.model.Rule],
    operations: dict[str, rescore.model.Operation | str] | None,
) -> odg.findings.FindingCategorisation:
    """
    Applies the `rescoring_rules` to the `current_categorisation`. A rescoring rule may either
    express a generic operation (specified in the rescoring ruleset), or a rescoring to a concrete
    categorisation id.
    """
    for rule in rescoring_rules:
        if operations and rule.operation in operations.keys():
            # specified operation is one of the pre-defined operations
            operation = operations[rule.operation]
        else:
            operation = rule.operation

        if isinstance(operation, str):
            if not operation.startswith(consts.RESCORING_OPERATOR_SET_TO_PREFIX):
                raise ValueError(
                    f'invalid {operation=}, must match pattern '
                    f'`{consts.RESCORING_OPERATOR_SET_TO_PREFIX}<categorisation-id>`',
                )
            operation = operation.removeprefix(consts.RESCORING_OPERATOR_SET_TO_PREFIX)

        elif isinstance(operation, rescore.model.Operation):
            for idx, op in enumerate(operation.order):
                if op != current_categorisation.id:
                    continue

                # use either the "<value>"-next operation ("value" might be negative)
                next_categorisation_idx = idx + operation.value

                # ensure lower and upper limit (specified via "order" property)
                next_categorisation_idx = min(next_categorisation_idx, len(operation.order) - 1)
                next_categorisation_idx = max(next_categorisation_idx, 0)

                operation = operation.order[next_categorisation_idx]
                break

        current_categorisation = finding_cfg.categorisation_by_id(operation)

    return current_categorisation


def iter_matching_sast_rescoring_rules(
    rescoring_rules: collections.abc.Iterable[rescore.model.SastRescoringRule],
    finding: odg.model.ArtefactMetadata,
) -> collections.abc.Generator[rescore.model.SastRescoringRule, None, None]:
    for rescoring_rule in rescoring_rules:
        if (
            any(
                re.match(condition.component_name, finding.artefact.component_name)
                for condition in rescoring_rule.match
            )
            and finding.data.sub_type in rescoring_rule.sub_types
        ):
            yield rescoring_rule


def rescoring_for_sast_finding(
    finding: odg.model.ArtefactMetadata,
    sast_finding_cfg: odg.findings.Finding,
    categorisation: odg.findings.FindingCategorisation,
    user: odg.model.User,
    creation_timestamp: datetime.datetime,
) -> odg.model.ArtefactMetadata | None:
    if (
        not categorisation
        or not categorisation.automatic_rescoring
        or not sast_finding_cfg.rescoring_ruleset
    ):
        return None

    matching_rules = list(
        iter_matching_sast_rescoring_rules(
            rescoring_rules=sast_finding_cfg.rescoring_ruleset.rules,
            finding=finding,
        ),
    )

    if not matching_rules:
        return None

    rescored_categorisation = rescore_finding(
        finding_cfg=sast_finding_cfg,
        current_categorisation=categorisation,
        rescoring_rules=matching_rules,
        operations=sast_finding_cfg.rescoring_ruleset.operations,
    )

    if rescored_categorisation.id == categorisation.id:
        return None  # categorisation did not change -> no need to create a rescoring

    return odg.model.ArtefactMetadata(
        artefact=finding.artefact,
        meta=odg.model.Metadata(
            datasource=finding.meta.datasource,
            type=odg.model.Datatype.RESCORING,
            creation_date=creation_timestamp,
            last_update=creation_timestamp,
        ),
        data=odg.model.CustomRescoring(
            finding=odg.model.RescoreSastFinding(
                sast_status=finding.data.sast_status,
                sub_type=finding.data.sub_type,
            ),
            referenced_type=odg.model.Datatype.SAST_FINDING,
            severity=rescored_categorisation.id,
            user=user,
            matching_rules=[rule.name for rule in matching_rules],
            comment='Automatically rescored due_date on rules.',
            allowed_processing_time=rescored_categorisation.allowed_processing_time_raw,
        ),
    )


def delivery_dashboard_rescoring_url(
    base_url: str,
    component_artefact_id: odg.model.ComponentArtefactId,
    finding_type: odg.model.Datatype,
    sprint: sm.Sprint | None = None,
) -> str:
    url = util.urljoin(base_url, '#/component')

    query_params = {
        'name': component_artefact_id.component_name,
        'view': 'bom',
        'rootExpanded': True,
        'findingType': finding_type,
    }

    if component_artefact_id.component_version:
        query_params['version'] = component_artefact_id.component_version

    if sprint:
        is_overdue = sprint.due_date < datetime.date.today()
        query_params['sprints'] = 'Overdue' if is_overdue else sprint.name

    if artefact_id := component_artefact_id.artefact:
        rescore_artefacts = (
            f'{artefact_id.artefact_name}|{artefact_id.artefact_version}|'
            f'{artefact_id.artefact_type}|{component_artefact_id.artefact_kind}'
        )

        if artefact_id.artefact_extra_id:
            rescore_artefacts += f'|{orjson.dumps(artefact_id.artefact_extra_id).decode("utf-8")}'

        query_params['rescoreArtefacts'] = rescore_artefacts

    query = urllib.parse.urlencode(
        query=query_params,
    )

    return f'{url}?{query}'
