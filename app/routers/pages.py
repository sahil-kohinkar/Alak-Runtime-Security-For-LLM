from fastapi import APIRouter, Depends
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.invariants import SacredGeometry
from app.middleware.auth import verify_token
from app.schemas.response import Envelope

router = APIRouter(tags=["pages"])


@router.get("/dashboard", response_class=HTMLResponse, summary="HITL dashboard")
async def hitl_dashboard():
    return FileResponse("app/static/dashboard.html")


@router.get("/analytics", response_class=HTMLResponse, summary="Analytics dashboard")
async def analytics_dashboard():
    return FileResponse("app/static/analytics.html")


@router.get("/", response_class=HTMLResponse, summary="Kohnex — AI Security")
async def landing():
    return FileResponse("app/static/kohnex.html")


@router.get("/alak", response_class=HTMLResponse, summary="Alak — Threat Detection")
async def alak_product():
    return FileResponse("app/static/index.html")


@router.get("/docs", response_class=HTMLResponse, summary="API documentation page")
async def api_docs():
    return FileResponse("app/static/docs.html")


@router.get("/status", response_class=HTMLResponse, summary="System status page")
async def system_status():
    return FileResponse("app/static/status.html")


@router.get("/pricing", response_class=HTMLResponse, summary="Pricing page")
async def pricing_page():
    return FileResponse("app/static/pricing.html")


@router.get("/invariants", response_class=HTMLResponse, summary="Invariants dashboard")
async def invariants_dashboard():
    return FileResponse("app/static/invariants.html")


@router.get("/dhumavati", response_class=HTMLResponse, summary="Dhumavati dashboard")
async def dhumavati_dashboard():
    return FileResponse("app/static/dhumavati.html")


@router.get("/how-it-works", response_class=HTMLResponse, summary="How it works")
async def how_it_works():
    return FileResponse("how_it_works.html")


@router.get("/competitors", response_class=HTMLResponse, summary="Competitive analysis")
async def competitor_analysis():
    return FileResponse("competitor_analysis.html")


@router.get("/benchmarks", response_class=HTMLResponse, summary="Benchmark results")
async def benchmark_report():
    return FileResponse("benchmark_report.html")


@router.get("/blog", response_class=HTMLResponse, summary="Blog")
async def blog_page():
    return FileResponse("app/static/blog.html")


@router.get("/whitepaper", response_class=HTMLResponse, summary="Technical Whitepaper")
async def whitepaper_page():
    return FileResponse("app/static/whitepaper.html")


@router.get("/benchmarks-report", response_class=HTMLResponse, summary="Benchmark Report")
async def benchmarks_report_page():
    return FileResponse("app/static/benchmarks-report.html")


@router.get("/demo", response_class=HTMLResponse, summary="Live Demo")
async def demo_page():
    return FileResponse("app/static/demo.html")


@router.get("/demo/report", response_class=HTMLResponse, summary="Demo test report")
async def demo_report():
    return FileResponse("app/static/demo-report.html")


@router.get("/investors", response_class=HTMLResponse, summary="Investor overview")
async def investors_page():
    return FileResponse("app/static/investors.html")


@router.get("/compare", response_class=HTMLResponse, summary="Competitive comparison")
async def compare_page():
    return FileResponse("app/static/compare.html")


@router.get("/chat", response_class=RedirectResponse, summary="NextChat demo")
async def nextchat_redirect():
    return RedirectResponse(url="http://localhost:3000", status_code=302)


@router.get("/robots.txt", response_class=HTMLResponse, summary="Robots.txt")
async def robots_txt():
    return FileResponse("app/static/robots.txt", media_type="text/plain")


@router.get("/sitemap.xml", response_class=HTMLResponse, summary="Sitemap")
async def sitemap_xml():
    return FileResponse("app/static/sitemap.xml", media_type="application/xml")


@router.get("/v1/invariants/check", response_model=Envelope, summary="Check invariants")
async def check_invariants(
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    geometry = SacredGeometry(db)
    return Envelope(data=await geometry.get_stats())
