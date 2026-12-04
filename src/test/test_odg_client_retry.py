import pytest
import requests.adapters

import delivery.client
import odg_client

BASE_URL = 'https://delivery-service.example.com'


@pytest.fixture(name='routes')
def _routes():
    return odg_client.DeliveryServiceRoutes(base_url=BASE_URL)


def _expected_retry(max_retries: int | None):
    return requests.adapters.HTTPAdapter(max_retries=max_retries).max_retries


@pytest.mark.parametrize('max_retries', (None, 0, 5))
def test_odg_client_auth_route_retries_post(routes, max_retries):
    client = odg_client.DeliveryServiceClient.for_oidc(
        routes=routes,
        token='token',
        max_retries=max_retries,
    )

    expected_retry = _expected_retry(max_retries)

    auth_retry = client._session.get_adapter(routes.auth()).max_retries
    assert 'POST' in auth_retry.allowed_methods
    assert auth_retry.total == expected_retry.total
    assert auth_retry.read == expected_retry.read

    other_retry = client._session.get_adapter(f'{BASE_URL}/other').max_retries
    assert 'POST' not in other_retry.allowed_methods

    # /auth/refresh rotates single-use refresh tokens -> must not be retried for POST
    refresh_retry = client._session.get_adapter(f'{routes.auth()}/refresh').max_retries
    assert 'POST' not in refresh_retry.allowed_methods
    assert refresh_retry.total == expected_retry.total


def test_for_anonymous_returns_anonymous_client(routes):
    client = odg_client.DeliveryServiceClient.for_anonymous(routes=routes)

    assert isinstance(client, odg_client._AnonymousDeliveryServiceClient)


def test_anonymous_client_does_not_authenticate(routes):
    client = odg_client.DeliveryServiceClient.for_anonymous(routes=routes)

    # anonymous auth is a no-op and must not set a bearer token
    client._authenticate()

    assert not client._bearer_token


def test_anonymous_client_sends_no_authorization_header(routes):
    client = odg_client.DeliveryServiceClient.for_anonymous(routes=routes)

    captured_headers = {}

    class _Response:
        status_code = 200

        def raise_for_status(self):
            pass

    def _fake_request(method, url, headers, timeout, **kwargs):
        captured_headers.update(headers)
        return _Response()

    client._session.request = _fake_request

    client.request(url=f'{BASE_URL}/artefacts/metadata')

    assert 'Authorization' not in captured_headers


@pytest.mark.parametrize('max_retries', (None, 0, 5))
def test_anonymous_client_auth_route_retries_post(routes, max_retries):
    client = odg_client.DeliveryServiceClient.for_anonymous(
        routes=routes,
        max_retries=max_retries,
    )

    expected_retry = _expected_retry(max_retries)

    auth_retry = client._session.get_adapter(routes.auth()).max_retries
    assert 'POST' in auth_retry.allowed_methods
    assert auth_retry.total == expected_retry.total

    routes = delivery.client.DeliveryServiceRoutes(base_url=BASE_URL)
    client = delivery.client.DeliveryServiceClient(
        routes=routes,
        auth_token='token',
        max_retries=max_retries,
    )

    expected_retry = _expected_retry(max_retries)

    auth_retry = client._session.get_adapter(routes.auth()).max_retries
    assert 'POST' in auth_retry.allowed_methods
    assert auth_retry.total == expected_retry.total
    assert auth_retry.read == expected_retry.read

    other_retry = client._session.get_adapter(f'{BASE_URL}/other').max_retries
    assert 'POST' not in other_retry.allowed_methods

    # /auth/refresh rotates single-use refresh tokens -> must not be retried for POST
    refresh_retry = client._session.get_adapter(f'{routes.auth()}/refresh').max_retries
    assert 'POST' not in refresh_retry.allowed_methods
    assert refresh_retry.total == expected_retry.total
