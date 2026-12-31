import datetime
import os

import pytest

import features
import paths
import sprints.github as sg
import sprints.util as su


@pytest.fixture
def no_sprints_file(monkeypatch):
    monkeypatch.setattr(paths, 'sprints_path', lambda *args, **kwargs: None)


@pytest.fixture(autouse=True)
def clear_sprints_cache():
    features.FeatureSprints.get_sprints_configuration.cache_clear()
    sg.milestones_cached.cache_clear()
    yield
    features.FeatureSprints.get_sprints_configuration.cache_clear()
    sg.milestones_cached.cache_clear()


# ---------------------------------------------------------------------------
# default sprints configuration
# ---------------------------------------------------------------------------


def test_default_sprints_cfg_is_daily():
    cfg = features.default_sprints_cfg()

    assert cfg.sprint_name_pattern == '%Y-%m-%d'
    assert cfg.days_per_sprint == 1
    assert cfg.cycles == 1
    assert cfg.offset == 0


def test_default_sprints_cfg_does_not_share_meta():
    assert features.default_sprints_cfg().meta is not features.default_sprints_cfg().meta


def test_iter_sprints_daily_name_equals_end_date():
    sprints_raw = list(features.iter_sprints(features.default_sprints_cfg()))

    end_dates = [datetime.date.fromisoformat(sprint['end_date']) for sprint in sprints_raw]
    assert all(sprint['name'] == sprint['end_date'] for sprint in sprints_raw)
    assert all(
        later - earlier == datetime.timedelta(days=1)
        for earlier, later in zip(end_dates, end_dates[1:])
    )
    assert len(set(end_dates)) == len(end_dates)
    assert datetime.date.today() in end_dates


def test_deserialise_sprints_falls_back_to_default(no_sprints_file):
    feature = features.deserialise_sprints({})

    assert feature.state is features.FeatureStates.AVAILABLE
    assert feature.sprints_cfg == features.default_sprints_cfg()


def test_deserialise_sprints_default_with_unset_env(monkeypatch, tmp_path):
    monkeypatch.delenv('SPRINTS_PATH', raising=False)
    monkeypatch.setattr(paths, '_features_path', str(tmp_path))

    feature = features.deserialise_sprints({})

    assert feature.state is features.FeatureStates.AVAILABLE
    assert feature.sprints_cfg.days_per_sprint == 1


def test_default_feature_sprints_configuration(no_sprints_file):
    feature = features.deserialise_sprints({})
    sprints_cfg = feature.get_sprints_configuration()

    today = datetime.date.today()
    due_dates = sorted(sprint.due_date for sprint in sprints_cfg.sprints)
    assert today in due_dates
    assert all(
        later - earlier == datetime.timedelta(days=1)
        for earlier, later in zip(due_dates, due_dates[1:])
    )
    assert all(sprint.name == sprint.due_date.isoformat() for sprint in sprints_cfg.sprints)

    sprint = su.find_sprint_for_ref_date(ref_date=today, sprints=sprints_cfg.sprints)
    assert sprint.due_date == today
    assert sprint.name == today.isoformat()
    assert sg.milestone_title(sprint) == f'sprint-{today.isoformat()}'


def test_explicit_sprint_name_pattern_keeps_generator_defaults(no_sprints_file):
    feature = features.deserialise_sprints({'sprint_name_pattern': '%y%S%C'})

    assert feature.state is features.FeatureStates.AVAILABLE
    assert feature.sprints_cfg.days_per_sprint == 14
    assert feature.sprints_cfg.cycles == 2
    assert feature.sprints_cfg.offset == -2


def test_explicit_sprints_file_is_honoured(tmp_path):
    sprints_file = tmp_path / 'sprints.yaml'
    sprints_file.write_text("sprints:\n  - name: '2501a'\n    end_date: '2025-01-21'\n")

    feature = features.deserialise_sprints({'sprintsRelpath': str(sprints_file)})

    assert feature.state is features.FeatureStates.AVAILABLE
    assert feature.sprints_cfg is None
    assert os.path.samefile(feature.sprints_relpath, sprints_file)

    sprints_cfg = feature.get_sprints_configuration()
    assert [sprint.name for sprint in sprints_cfg.sprints] == ['2501a']
