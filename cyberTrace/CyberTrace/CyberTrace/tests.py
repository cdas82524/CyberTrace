from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse


class AccountFlowTests(TestCase):
    def test_home_and_account_pages_render(self):
        for route_name in ("home", "login", "signup"):
            with self.subTest(page=route_name):
                response = self.client.get(reverse(route_name))
                self.assertEqual(response.status_code, 200)

    def test_signup_creates_user_and_logs_them_in(self):
        response = self.client.post(
            reverse("signup"),
            {
                "username": "traceuser",
                "password1": "Tide-lantern-92!Velvet",
                "password2": "Tide-lantern-92!Velvet",
            },
        )

        self.assertRedirects(response, reverse("dashboard"))
        self.assertTrue(
            get_user_model().objects.filter(username="traceuser").exists()
        )
        self.assertEqual(
            self.client.session["_auth_user_id"],
            str(get_user_model().objects.get(username="traceuser").pk),
        )

    def test_login_authenticates_user(self):
        get_user_model().objects.create_user(
            username="traceuser",
            password="Tide-lantern-92!Velvet",
        )

        response = self.client.post(
            reverse("login"),
            {
                "username": "traceuser",
                "password": "Tide-lantern-92!Velvet",
            },
        )

        self.assertRedirects(response, reverse("dashboard"))

    def test_dashboard_redirects_anonymous_user_to_login(self):
        response = self.client.get(reverse("dashboard"))

        self.assertRedirects(
            response,
            f"{reverse('login')}?next={reverse('dashboard')}",
        )

    def test_logout_ends_session(self):
        user = get_user_model().objects.create_user(
            username="traceuser",
            password="Tide-lantern-92!Velvet",
        )
        self.client.force_login(user)

        response = self.client.post(reverse("logout"))

        self.assertRedirects(response, reverse("home"))
        self.assertNotIn("_auth_user_id", self.client.session)
