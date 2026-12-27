"""Demo service for the evaluation. It is never run."""

from cryptography.fernet import Fernet
from django.http import JsonResponse


def encrypt(request):
    token = Fernet(Fernet.generate_key()).encrypt(request.body)
    return JsonResponse({"token": token.decode()})
