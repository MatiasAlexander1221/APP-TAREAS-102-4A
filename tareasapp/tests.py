from datetime import timedelta
from django.test import TestCase
from django.contrib.auth.models import User
from django.core.exceptions import ValidationError
from django.utils import timezone
from rest_framework.test import APIClient
from .models import Destino, SesionUsuario


class BirdRoadTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="viajero_test", password="Password123!")
        self.client = APIClient()
        self.fecha_futura = timezone.now().date() + timedelta(days=10)

        self.destino = Destino.objects.create(
            nombre="Ruta de los Lagos",
            ciudad_pais="Puerto Varas, Chile",
            descripcion="Recorrido por lagos y volcanes del sur.",
            precio="180000.00",
            cupos_disponibles=8,
            fecha_salida=self.fecha_futura,
            activo=True,
        )

    def test_validacion_precio_negativo_en_destino(self):
        destino_invalido = Destino(
            nombre="Viaje Error",
            ciudad_pais="Lima, Perú",
            descripcion="Precio inválido",
            precio="-500.00",
            cupos_disponibles=5,
            fecha_salida=self.fecha_futura,
        )
        with self.assertRaises(ValidationError):
            destino_invalido.save()

    def test_jwt_login_y_listado_destinos(self):
        login_resp = self.client.post(
            "/api/login/",
            {"username": "viajero_test", "password": "Password123!"},
            format="json",
        )
        self.assertEqual(login_resp.status_code, 200)
        access_token = login_resp.data["access"]

        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {access_token}")
        api_resp = self.client.get("/api/destinos/")
        self.assertEqual(api_resp.status_code, 200)
        self.assertEqual(len(api_resp.data), 1)
        self.assertEqual(api_resp.data[0]["nombre"], "Ruta de los Lagos")

    def test_sesion_usuario_revocacion(self):
        sesion = SesionUsuario.objects.create(
            usuario=self.user,
            session_key="sesion-prueba-123",
            activa=True,
            expira_en=timezone.now() + timedelta(days=1),
        )
        self.assertTrue(sesion.esta_vigente())
        sesion.revocar()
        self.assertFalse(sesion.esta_vigente())
        self.assertFalse(sesion.activa)