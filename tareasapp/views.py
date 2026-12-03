from datetime import timedelta
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import authenticate, login, logout
from django.contrib import messages
from django.core.exceptions import ValidationError
from django.http import JsonResponse
from django.utils import timezone

from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework_simplejwt.authentication import JWTAuthentication
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.exceptions import TokenError, InvalidToken

from .models import Destino, SesionUsuario
from .decorators import sesion_requerida


def _registrar_sesion_bd(request, usuario, jti_refresh=None):
    if not request.session.session_key:
        request.session.save()
    session_key = request.session.session_key
    expira_en = timezone.now() + timedelta(seconds=request.session.get_expiry_age())

    SesionUsuario.objects.filter(session_key=session_key).exclude(usuario=usuario).update(
        activa=False, revocada_en=timezone.now()
    )

    sesion, _ = SesionUsuario.objects.update_or_create(
        session_key=session_key,
        defaults={
            "usuario": usuario,
            "jti_refresh": jti_refresh,
            "activa": True,
            "expira_en": expira_en,
            "revocada_en": None,
        },
    )
    return sesion


# VISTAS

def login_pagina(request):
    if request.user.is_authenticated and request.session.session_key:
        sesion_db = SesionUsuario.objects.filter(
            usuario=request.user,
            session_key=request.session.session_key,
            activa=True,
        ).first()
        if sesion_db and sesion_db.esta_vigente():
            return redirect("inicio")

    if request.method == "POST":
        username = request.POST.get("username", "").strip()
        password = request.POST.get("password", "")
        recordar = request.POST.get("recordar_sesion") == "on"

        if not username or not password:
            messages.error(request, "Debes ingresar usuario y contraseña.")
            return render(request, "tareasapp/login.html")

        usuario = authenticate(request, username=username, password=password)
        if usuario is None:
            messages.error(request, "Credenciales inválidas.")
            return render(request, "tareasapp/login.html")

        login(request, usuario)
        request.session.set_expiry(60 * 60 * 24 * 7 if recordar else 60 * 60 * 24 * 3)
        _registrar_sesion_bd(request, usuario)
        messages.success(request, f"¡Bienvenido a BirdRoad, {usuario.username}!")
        return redirect("inicio")

    return render(request, "tareasapp/login.html")


@sesion_requerida
def logout_vista(request):
    if request.session.session_key:
        SesionUsuario.objects.filter(
            usuario=request.user, session_key=request.session.session_key
        ).update(activa=False, revocada_en=timezone.now())
    logout(request)
    messages.info(request, "Sesión cerrada correctamente.")
    return redirect("login_pagina")


@sesion_requerida
def inicio(request):
    destinos = Destino.objects.all()
    return render(request, "tareasapp/inicio.html", {"destinos": destinos})


@sesion_requerida
def crear_destino(request):
    if request.method == "POST":
        try:
            destino = Destino(
                nombre=request.POST.get("nombre", "").strip(),
                ciudad_pais=request.POST.get("ciudad_pais", "").strip(),
                descripcion=request.POST.get("descripcion", "").strip(),
                precio=request.POST.get("precio", ""),
                cupos_disponibles=request.POST.get("cupos_disponibles", "1"),
                fecha_salida=request.POST.get("fecha_salida", ""),
                activo=request.POST.get("activo", "on") == "on",
            )
            destino.save()
            messages.success(request, "Destino creado correctamente en BirdRoad.")
            return redirect("inicio")
        except (ValidationError, ValueError) as exc:
            messages.error(request, f"Error de validación: {exc}")

    return render(request, "tareasapp/crear.html")


@sesion_requerida
def detalle_destino(request, id):
    destino = get_object_or_404(Destino, id=id)
    return render(request, "tareasapp/detalle.html", {"destino": destino})


@sesion_requerida
def editar_destino(request, id):
    destino = get_object_or_404(Destino, id=id)
    if request.method == "POST":
        try:
            destino.nombre = request.POST.get("nombre", "").strip()
            destino.ciudad_pais = request.POST.get("ciudad_pais", "").strip()
            destino.descripcion = request.POST.get("descripcion", "").strip()
            destino.precio = request.POST.get("precio", "")
            destino.cupos_disponibles = request.POST.get("cupos_disponibles", "0")
            destino.fecha_salida = request.POST.get("fecha_salida", "")
            destino.activo = request.POST.get("activo") == "on"
            destino.save()
            messages.success(request, "Destino actualizado.")
            return redirect("detalle_destino", id=destino.id)
        except (ValidationError, ValueError) as exc:
            messages.error(request, f"Error de validación: {exc}")

    return render(request, "tareasapp/editar.html", {"destino": destino})


@sesion_requerida
def eliminar_destino(request, id):
    destino = get_object_or_404(Destino, id=id)
    if request.method == "POST":
        destino.delete()
        messages.success(request, "Destino eliminado.")
        return redirect("inicio")
    return render(request, "tareasapp/eliminar.html", {"destino": destino})


# AUTENTICACION

class LoginJwtApiView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        username = request.data.get("username")
        password = request.data.get("password")

        if not username or not password:
            return Response(
                {"error": "Debes enviar 'username' y 'password'."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        usuario = authenticate(request=request, username=username, password=password)
        if usuario is None:
            return Response(
                {"error": "Usuario o contraseña incorrectos."},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        refresh = RefreshToken.for_user(usuario)
        _registrar_sesion_bd(request, usuario, jti_refresh=str(refresh.get("jti", "")))

        return Response(
            {
                "mensaje": "Autenticación JWT exitosa en BirdRoad",
                "usuario": usuario.username,
                "access": str(refresh.access_token),
                "refresh": str(refresh),
            },
            status=status.HTTP_200_OK,
        )


class RefreshJwtApiView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        refresh_token_str = request.data.get("refresh")
        if not refresh_token_str:
            return Response(
                {"error": "El campo 'refresh' es obligatorio."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            refresh = RefreshToken(refresh_token_str)
            jti_anterior = str(refresh.get("jti", ""))

            if jti_anterior:
                sesion_revocada = SesionUsuario.objects.filter(
                    jti_refresh=jti_anterior, activa=False
                ).first()
                if sesion_revocada:
                    return Response(
                        {"error": "La sesión asociada a este Refresh Token fue revocada."},
                        status=status.HTTP_401_UNAUTHORIZED,
                    )

            nuevo_access = str(refresh.access_token)
            data = {"access": nuevo_access}

            refresh.set_jti()
            refresh.set_exp()
            nuevo_refresh_str = str(refresh)
            nuevo_jti = str(refresh.get("jti", ""))
            data["refresh"] = nuevo_refresh_str

            user_id = refresh.get("user_id")
            if user_id and jti_anterior:
                SesionUsuario.objects.filter(
                    usuario_id=user_id, jti_refresh=jti_anterior, activa=True
                ).update(jti_refresh=nuevo_jti)

            return Response(data, status=status.HTTP_200_OK)
        except (TokenError, InvalidToken):
            return Response(
                {"error": "Refresh Token inválido o expirado."},
                status=status.HTTP_401_UNAUTHORIZED,
            )


class LogoutJwtApiView(APIView):
    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAuthenticated]

    def post(self, request):
        jti_refresh = request.data.get("jti_refresh")
        qs = SesionUsuario.objects.filter(usuario=request.user, activa=True)
        if jti_refresh:
            qs = qs.filter(jti_refresh=jti_refresh)
        actualizadas = qs.update(activa=False, revocada_en=timezone.now())
        return Response(
            {"mensaje": "Sesión revocada correctamente.", "sesiones_revocadas": actualizadas},
            status=status.HTTP_200_OK,
        )


# CRUD

def _serializar_destino(d):
    return {
        "id": d.id,
        "nombre": d.nombre,
        "ciudad_pais": d.ciudad_pais,
        "descripcion": d.descripcion,
        "precio": str(d.precio),
        "cupos_disponibles": d.cupos_disponibles,
        "fecha_salida": d.fecha_salida.isoformat(),
        "activo": d.activo,
    }


class DestinosApiView(APIView):
    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAuthenticated]

    def get(self, request):
        destinos = Destino.objects.all()
        return Response([_serializar_destino(d) for d in destinos], status=status.HTTP_200_OK)

    def post(self, request):
        campos = ["nombre", "ciudad_pais", "descripcion", "precio", "cupos_disponibles", "fecha_salida"]
        faltantes = [c for c in campos if request.data.get(c) in [None, ""]]
        if faltantes:
            return Response(
                {"error": f"Faltan campos obligatorios: {', '.join(faltantes)}"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            destino = Destino(
                nombre=str(request.data.get("nombre")).strip(),
                ciudad_pais=str(request.data.get("ciudad_pais")).strip(),
                descripcion=str(request.data.get("descripcion")).strip(),
                precio=request.data.get("precio"),
                cupos_disponibles=request.data.get("cupos_disponibles"),
                fecha_salida=request.data.get("fecha_salida"),
                activo=bool(request.data.get("activo", True)),
            )
            destino.save()
        except (ValidationError, ValueError) as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        return Response(
            {"mensaje": "Destino creado en BirdRoad", "destino": _serializar_destino(destino)},
            status=status.HTTP_201_CREATED,
        )


class DestinoDetalleApiView(APIView):
    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAuthenticated]

    def get(self, request, id):
        destino = get_object_or_404(Destino, id=id)
        return Response(_serializar_destino(destino), status=status.HTTP_200_OK)

    def put(self, request, id):
        destino = get_object_or_404(Destino, id=id)
        campos = ["nombre", "ciudad_pais", "descripcion", "precio", "cupos_disponibles", "fecha_salida", "activo"]
        faltantes = [c for c in campos if c not in request.data or request.data.get(c) in [None, ""]]
        if faltantes:
            return Response(
                {"error": f"PUT requiere todos los campos. Faltan o están vacíos: {', '.join(faltantes)}"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            destino.nombre = str(request.data.get("nombre")).strip()
            destino.ciudad_pais = str(request.data.get("ciudad_pais")).strip()
            destino.descripcion = str(request.data.get("descripcion")).strip()
            destino.precio = request.data.get("precio")
            destino.cupos_disponibles = request.data.get("cupos_disponibles")
            destino.fecha_salida = request.data.get("fecha_salida")
            destino.activo = bool(request.data.get("activo"))
            destino.save()
        except (ValidationError, ValueError) as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        return Response(
            {"mensaje": "Destino actualizado en BirdRoad", "destino": _serializar_destino(destino)},
            status=status.HTTP_200_OK,
        )

    def delete(self, request, id):
        destino = get_object_or_404(Destino, id=id)
        destino.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


# DOCUMENTACION OPENAPI / SWAGGER

def openapi_schema_view(request):
    schema = {
        "openapi": "3.0.0",
        "info": {
            "title": "BirdRoad API",
            "version": "1.0.0",
            "description": "Documentación OpenAPI/Swagger para autenticación JWT, sesiones y CRUD de destinos en BirdRoad.",
        },
        "components": {
            "securitySchemes": {
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT",
                }
            },
            "schemas": {
                "DestinoPayload": {
                    "type": "object",
                    "required": [
                        "nombre",
                        "ciudad_pais",
                        "descripcion",
                        "precio",
                        "cupos_disponibles",
                        "fecha_salida",
                    ],
                    "properties": {
                        "nombre": {"type": "string", "example": "Valle del Elqui"},
                        "ciudad_pais": {"type": "string", "example": "Vicuña, Chile"},
                        "descripcion": {
                            "type": "string",
                            "example": "Tour astronómico y viñedos en el valle.",
                        },
                        "precio": {"type": "string", "example": "185000.00"},
                        "cupos_disponibles": {"type": "integer", "example": 10},
                        "fecha_salida": {
                            "type": "string",
                            "format": "date",
                            "example": "2026-12-20",
                        },
                        "activo": {"type": "boolean", "example": True},
                    },
                }
            },
        },
        "security": [{"BearerAuth": []}],
        "paths": {
            "/api/login/": {
                "post": {
                    "summary": "Obtener Access Token y Refresh Token",
                    "security": [],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["username", "password"],
                                    "properties": {
                                        "username": {
                                            "type": "string",
                                            "example": "usuarioxd",
                                        },
                                        "password": {
                                            "type": "string",
                                            "example": "tu_password",
                                        },
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {"description": "Tokens generados y sesión registrada"},
                        "400": {"description": "Faltan credenciales"},
                        "401": {"description": "Credenciales inválidas"},
                    },
                }
            },
            "/api/token/refresh/": {
                "post": {
                    "summary": "Renovar Access Token con Refresh Token",
                    "security": [],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["refresh"],
                                    "properties": {
                                        "refresh": {"type": "string"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {"description": "Access token renovado"},
                        "400": {"description": "Falta el campo refresh"},
                        "401": {"description": "Refresh token inválido, expirado o revocado"},
                    },
                }
            },
            "/api/logout/": {
                "post": {
                    "summary": "Revocar sesión activa en base de datos",
                    "requestBody": {
                        "required": False,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "jti_refresh": {"type": "string"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {"description": "Sesión revocada correctamente"},
                        "401": {"description": "No autorizado"},
                    },
                }
            },
            "/api/destinos/": {
                "get": {
                    "summary": "Listar todos los destinos",
                    "responses": {
                        "200": {"description": "Lista JSON de destinos"},
                        "401": {"description": "No autorizado"},
                    },
                },
                "post": {
                    "summary": "Crear un nuevo destino",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "$ref": "#/components/schemas/DestinoPayload"
                                }
                            }
                        },
                    },
                    "responses": {
                        "201": {"description": "Destino creado en MySQL"},
                        "400": {"description": "Datos inválidos o campos faltantes"},
                        "401": {"description": "No autorizado"},
                    },
                },
            },
            "/api/destinos/{id}/": {
                "get": {
                    "summary": "Consultar un destino por ID",
                    "parameters": [
                        {
                            "name": "id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "integer"},
                        }
                    ],
                    "responses": {
                        "200": {"description": "Detalle del destino"},
                        "401": {"description": "No autorizado"},
                        "404": {"description": "Destino no encontrado"},
                    },
                },
                "put": {
                    "summary": "Actualizar un destino existente por ID",
                    "parameters": [
                        {
                            "name": "id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "integer"},
                        }
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "$ref": "#/components/schemas/DestinoPayload"
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {"description": "Destino actualizado"},
                        "400": {"description": "Datos inválidos o campos faltantes"},
                        "401": {"description": "No autorizado"},
                        "404": {"description": "Destino no encontrado"},
                    },
                },
                "delete": {
                    "summary": "Eliminar un destino existente por ID",
                    "parameters": [
                        {
                            "name": "id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "integer"},
                        }
                    ],
                    "responses": {
                        "204": {"description": "Destino eliminado sin contenido"},
                        "401": {"description": "No autorizado"},
                        "404": {"description": "Destino no encontrado"},
                    },
                },
            },
        },
    }
    return JsonResponse(schema)


def swagger_ui_view(request):
    return render(request, "tareasapp/swagger.html")
