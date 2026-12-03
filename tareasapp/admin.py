from django.contrib import admin
from .models import Destino, Reserva, SesionUsuario


@admin.register(Destino)
class DestinoAdmin(admin.ModelAdmin):
    list_display = ("id", "nombre", "ciudad_pais", "precio", "cupos_disponibles", "fecha_salida", "activo")
    list_filter = ("activo", "fecha_salida")
    search_fields = ("nombre", "ciudad_pais")


@admin.register(Reserva)
class ReservaAdmin(admin.ModelAdmin):
    list_display = ("id", "usuario", "destino", "cantidad_pasajeros", "estado", "fecha_reserva")
    list_filter = ("estado", "fecha_reserva")
    search_fields = ("usuario__username", "destino__nombre")


@admin.register(SesionUsuario)
class SesionUsuarioAdmin(admin.ModelAdmin):
    list_display = ("id", "usuario", "session_key", "activa", "creada_en", "expira_en", "revocada_en")
    list_filter = ("activa",)
    search_fields = ("usuario__username", "session_key", "jti_refresh")