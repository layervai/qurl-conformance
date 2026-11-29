"""qURL cross-language conformance vectors (Python accessor)."""
import json
from importlib import resources


def _load(name: str):
    return json.loads((resources.files(__package__) / "_data" / name).read_text(encoding="utf-8"))


def qv2_vectors():
    """Return the parsed qv2_conformance_vectors.json."""
    return _load("qv2_conformance_vectors.json")


def issuer_signature_vectors():
    """Return the parsed issuer_signature_vectors.json."""
    return _load("issuer_signature_vectors.json")


def relay_knock_vectors():
    """Return the parsed relay_knock_golden.json."""
    return _load("relay_knock_golden.json")


def agent_registration_vectors():
    """Return the parsed agent_registration_golden.json."""
    return _load("agent_registration_golden.json")


def agent_assignment_vectors():
    """Return the parsed agent_assignment_golden.json."""
    return _load("agent_assignment_golden.json")


def agent_knock_application_vectors():
    """Return the parsed agent_knock_application_vectors.json."""
    return _load("agent_knock_application_vectors.json")


def agent_session_control_vectors():
    """Return the parsed agent_session_control_vectors.json."""
    return _load("agent_session_control_vectors.json")


def agent_api_key_id_vectors():
    """Return the parsed agent_api_key_id_vectors.json."""
    return _load("agent_api_key_id_vectors.json")


def assignment_ticket_vectors():
    """Return the parsed assignment_ticket_v1_vectors.json."""
    return _load("assignment_ticket_v1_vectors.json")


def connector_resource_lst_v1_vectors():
    """Return the parsed connector_resource_lst_v1_vectors.json."""
    return _load("connector_resource_lst_v1_vectors.json")


def connector_hub_lst_cookie_vectors():
    """Return the parsed connector_hub_lst_cookie_v1_vectors.json."""
    return _load("connector_hub_lst_cookie_v1_vectors.json")


def agent_credential_recovery_vectors():
    """Return the parsed agent_credential_recovery_v1_vectors.json."""
    return _load("agent_credential_recovery_v1_vectors.json")


def crid_v1_vectors():
    """Return the parsed crid_v1_vectors.json."""
    return _load("crid_v1_vectors.json")


def crid_link_knock_v1_vectors():
    """Return the parsed crid_link_knock_v1_vectors.json."""
    return _load("crid_link_knock_v1_vectors.json")


def target_path_v1_vectors():
    """Return the parsed target_path_v1_vectors.json."""
    return _load("target_path_v1_vectors.json")


def private_upload_v1_vectors():
    """Return the parsed private_upload_v1_vectors.json."""
    return _load("private_upload_v1_vectors.json")


def short_link_v1_vectors():
    """Return the parsed short_link_v1_vectors.json."""
    return _load("short_link_v1_vectors.json")
