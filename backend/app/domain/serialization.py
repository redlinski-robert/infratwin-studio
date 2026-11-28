"""Safe YAML / JSON serialization for InfraTwin models."""
import yaml
from pydantic import ValidationError
from app.domain.schemas import Model
from app.domain.validation import InvalidModel


def model_to_yaml(model: Model) -> str:
    return yaml.safe_dump(
        model.model_dump(),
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
