"""Built-in architecture templates endpoints."""
import json
from fastapi import APIRouter, Depends, HTTPException
import yaml
from app.core.auth import Actor, get_current_actor
from app.core.config import TEMPLATES_DIR

router = APIRouter(prefix="/api/v1/templates", tags=["templates"])


def _load_templates() -> list[dict]:
    items: list[dict] = []
    if not TEMPLATES_DIR.is_dir():
        return items
    for path in sorted(TEMPLATES_DIR.iterdir()):
        if path.suffix not in (".json", ".yaml", ".yml"):
            continue
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw) if path.suffix == ".json" else yaml.safe_load(raw)
        if not isinstance(data, dict) or "model" not in data:
            continue
        items.append(
            {
                "key": data.get("key", path.stem),
                "name": data.get("name", path.stem),
                "description": data.get("description", ""),
                "category": data.get("category", "Reference"),
                "component_count": len(data["model"].get("components", [])),
                "relationship_count": len(data["model"].get("relationships", [])),
                "model": data["model"],
            }
        )
    return items


@router.get("")
def list_templates(_actor: Actor = Depends(get_current_actor)):
    return [
        {k: v for k, v in item.items() if k != "model"}
        for item in _load_templates()
    ]


@router.get("/{template_key}")
def get_template(template_key: str, _actor: Actor = Depends(get_current_actor)):
    for item in _load_templates():
        if item["key"] == template_key:
            return item
    raise HTTPException(status_code=404, detail="Template not found")
