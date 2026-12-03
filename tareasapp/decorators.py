from functools import wraps
from django.shortcuts import redirect
from django.contrib import messages
from django.contrib.auth import logout
from .models import SesionUsuario


def sesion_requerida(view_func):
    @wraps(view_func)
    def _wrapped_view(request, *args, **kwargs):
        if not request.user.is_authenticated or not request.session.session_key:
            messages.warning(request, "Debes iniciar sesión para acceder a BirdRoad.")
            return redirect("login_pagina")

        sesion_db = SesionUsuario.objects.filter(
            usuario=request.user,
            session_key=request.session.session_key,
            activa=True,
        ).first()

        if not sesion_db or not sesion_db.esta_vigente():
            if sesion_db:
                sesion_db.revocar()
            logout(request)
            messages.warning(request, "Tu sesión expiró o fue cerrada. Inicia sesión nuevamente.")
            return redirect("login_pagina")

        request.sesion_birdroad = sesion_db
        return view_func(request, *args, **kwargs)

    return _wrapped_view