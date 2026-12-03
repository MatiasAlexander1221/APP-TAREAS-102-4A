from django.urls import path
from . import views

urlpatterns = [
    path("", views.login_pagina, name="login_pagina"),
    path("logout/", views.logout_vista, name="logout_vista"),
    path("destinos/", views.inicio, name="inicio"),
    path("crear/", views.crear_destino, name="crear_destino"),
    path("detalle/<int:id>/", views.detalle_destino, name="detalle_destino"),
    path("editar/<int:id>/", views.editar_destino, name="editar_destino"),
    path("eliminar/<int:id>/", views.eliminar_destino, name="eliminar_destino"),

    path("api/login/", views.LoginJwtApiView.as_view(), name="login_jwt_api"),
    path("api/token/refresh/", views.RefreshJwtApiView.as_view(), name="refresh_jwt_api"),
    path("api/logout/", views.LogoutJwtApiView.as_view(), name="logout_jwt_api"),

    path("api/destinos/", views.DestinosApiView.as_view(), name="api_destinos"),
    path("api/destinos/<int:id>/", views.DestinoDetalleApiView.as_view(), name="api_destino_detalle"),
    
    path("api/schema/", views.openapi_schema_view, name="openapi_schema"),
    path("api/docs/", views.swagger_ui_view, name="swagger_ui"),
]
