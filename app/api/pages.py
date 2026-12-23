"""Server-rendered Bootstrap 5 HTML shell routes for HISN."""

from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

_TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))

router = APIRouter(include_in_schema=False)


@router.get("/", response_class=RedirectResponse)
def root_redirect() -> RedirectResponse:
    return RedirectResponse(url="/login", status_code=302)


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request, "login.html")


@router.get("/customer", response_class=HTMLResponse)
def customer_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request, "customer.html")


@router.get("/officer", response_class=HTMLResponse)
def officer_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request, "officer.html")


@router.get("/admin", response_class=HTMLResponse)
def admin_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request, "admin.html")
