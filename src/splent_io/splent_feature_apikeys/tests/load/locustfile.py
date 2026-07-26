from locust import HttpUser, TaskSet, task
from splent_framework.environment.host import get_host_for_locust_testing


class ApiTokenBehavior(TaskSet):
    """Drive the two unauthenticated answers.

    Minting needs real credentials, and the endpoint that mints is throttled
    on purpose, so a load test exercises the refusal paths instead: an
    anonymous whoami, and an exchange with credentials that never work.
    """

    @task(3)
    def whoami_without_a_token(self):
        response = self.client.get("/api/v1/auth/whoami", name="whoami (anonymous)")
        if response.status_code != 401:
            print(f"whoami expected 401, got {response.status_code}")

    @task(1)
    def exchange_bad_credentials(self):
        response = self.client.post(
            "/api/v1/auth/tokens",
            json={"email": "load@example.com", "password": "wrong"},
            name="tokens (bad credentials)",
        )
        # 429 is a pass: it means the throttle is doing its job under load.
        if response.status_code not in (401, 429):
            print(f"token exchange expected 401 or 429, got {response.status_code}")


class ApiTokenUser(HttpUser):
    tasks = [ApiTokenBehavior]
    min_wait = 5000
    max_wait = 9000
    host = get_host_for_locust_testing()
