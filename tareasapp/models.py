from django.db import models
from django.contrib.auth.models import User
from django.core.exceptions import ValidationError
from django.utils import timezone


class Destino(models.Model):
    nombre = models.CharField(max_length=120)
    ciudad_pais = models.CharField(max_length=120)
    descripcion = models.TextField()
    precio = models.DecimalField(max_digits=10, decimal_places=2)
    cupos_disponibles = models.PositiveIntegerField(default=10)
    fecha_salida = models.DateField()
    activo = models.BooleanField(default=True)
    creado_en = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'birdroad_destinos'
        ordering = ['fecha_salida', 'nombre']

    def clean(self):
        errors = {}
        if self.precio is not None and self.precio <= 0:
            errors['precio'] = 'El precio del viaje debe ser mayor a 0.'
        if self.fecha_salida and self.fecha_salida < timezone.now().date():
            errors['fecha_salida'] = 'La fecha de salida no puede ser anterior a hoy.'
        if errors:
            raise ValidationError(errors)

    def save(self, *args, **kwargs):
        self.full_clean()
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.nombre} ({self.ciudad_pais})"


class Reserva(models.Model):
    ESTADOS = [
        ('PENDIENTE', 'Pendiente'),
        ('CONFIRMADA', 'Confirmada'),
        ('CANCELADA', 'Cancelada'),
    ]

    usuario = models.ForeignKey(User, on_delete=models.CASCADE, related_name='reservas')
    destino = models.ForeignKey(Destino, on_delete=models.CASCADE, related_name='reservas')
    cantidad_pasajeros = models.PositiveIntegerField(default=1)
    estado = models.CharField(max_length=15, choices=ESTADOS, default='PENDIENTE')
    notas = models.TextField(blank=True, null=True)
    fecha_reserva = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'birdroad_reservas'
        ordering = ['-fecha_reserva']

    def clean(self):
        errors = {}
        if self.cantidad_pasajeros is not None and self.cantidad_pasajeros < 1:
            errors['cantidad_pasajeros'] = 'Debe reservar al menos 1 pasajero.'
        if self.destino_id and not self.destino.activo:
            errors['destino'] = 'Este destino no se encuentra disponible actualmente.'
        if self.destino_id and self.cantidad_pasajeros:
            if self.pk is None and self.cantidad_pasajeros > self.destino.cupos_disponibles:
                errors['cantidad_pasajeros'] = (
                    f'Solo quedan {self.destino.cupos_disponibles} cupos disponibles.'
                )
        if errors:
            raise ValidationError(errors)

    def save(self, *args, **kwargs):
        self.full_clean()
        super().save(*args, **kwargs)

    def __str__(self):
        return f"Reserva #{self.id} - {self.usuario.username} -> {self.destino.nombre}"


class SesionUsuario(models.Model):
    """
    Tabla exigida para registrar, administrar y revocar sesiones y tokens JWT en MySQL.
    """
    usuario = models.ForeignKey(User, on_delete=models.CASCADE, related_name='sesiones_activas')
    session_key = models.CharField(max_length=64, unique=True)
    jti_refresh = models.CharField(max_length=255, blank=True, null=True)
    activa = models.BooleanField(default=True)
    creada_en = models.DateTimeField(auto_now_add=True)
    expira_en = models.DateTimeField()
    revocada_en = models.DateTimeField(blank=True, null=True)

    class Meta:
        db_table = 'birdroad_sesiones'
        ordering = ['-creada_en']

    def esta_vigente(self):
        return self.activa and self.expira_en > timezone.now()

    def revocar(self):
        self.activa = False
        self.revocada_en = timezone.now()
        self.save(update_fields=['activa', 'revocada_en'])

    def __str__(self):
        estado = "Activa" if self.esta_vigente() else "Inactiva/Revocada"
        return f"Sesión {self.usuario.username} ({estado})"