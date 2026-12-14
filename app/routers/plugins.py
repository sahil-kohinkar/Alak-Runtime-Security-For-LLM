from fastapi import APIRouter, Depends

from app.hooks import hooks
from app.middleware.auth import verify_token
from app.plugin import OraclePlugin, plugin_registry
from app.schemas.response import Envelope

router = APIRouter(tags=["plugins"])


@router.get("/v1/plugins", response_model=Envelope, summary="List plugins")
async def list_plugins(
    _: dict = Depends(verify_token),
):
    plugins = []
    for p in plugin_registry.list_all():
        plugins.append(
            {
                "name": p.name,
                "version": p.version,
                "type": p.plugin_type,
                "status": p.status.value,
                "author": p.author,
                "description": p.description,
            }
        )
    return Envelope(data=plugins)


@router.post("/v1/plugins/register", response_model=Envelope, summary="Register plugin")
async def register_plugin(
    name: str,
    plugin_type: str = "custom",
    _: dict = Depends(verify_token),
):
    if plugin_registry.get(name):
        return Envelope(data={"status": "already_registered", "name": name})

    class DynamicPlugin(OraclePlugin):
        pass

    plugin = DynamicPlugin()
    plugin.name = name
    plugin.plugin_type = plugin_type
    plugin_registry.register(plugin)
    await plugin.on_load()
    await plugin.on_init()
    await plugin.on_start()
    return Envelope(data={"status": "registered", "name": name, "type": plugin_type})


@router.get("/v1/hooks", response_model=Envelope, summary="Get hook stats")
async def hook_stats(_: dict = Depends(verify_token)):
    return Envelope(data=hooks.stats())
