"""Safe YAML / JSON serialization for InfraTwin models (with automatic secret redaction on export)."""
import yaml
from pydantic import ValidationError
from app.core.secrets import sanitize_model_dict_for_export
from app.domain.schemas import Model
from app.domain.validation import InvalidModel


def model_to_export_dict(model: Model) -> dict:
    return sanitize_model_dict_for_export(model.model_dump())


def model_to_yaml(model: Model) -> str:
    return yaml.safe_dump(
        model_to_export_dict(model),
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False,
    )


def yaml_to_model(raw_yaml: str) -> Model:
    try:
        data = yaml.safe_load(raw_yaml)
    except yaml.YAMLError as exc:
        raise InvalidModel(f"Invalid YAML syntax: {exc}") from exc
    if not isinstance(data, dict):
        raise InvalidModel("YAML document must be a mapping representing an InfraTwin model")
    try:
        return Model.model_validate(data)
    except ValidationError as exc:
        raise InvalidModel(str(exc)) from exc
