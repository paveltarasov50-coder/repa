from uvicorn import run

from mikrocata.api.app import create_app
from mikrocata.config import get_settings


app = create_app()


if __name__ == "__main__":
    settings = get_settings()
    run("main:app", host=settings.app_host, port=settings.app_port, reload=False)
