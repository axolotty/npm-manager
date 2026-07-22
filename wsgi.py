"""Point d'entrée WSGI (gunicorn)."""
from app import create_app

application = create_app()
app = application
