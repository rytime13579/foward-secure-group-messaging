from typing import TypedDict, cast

from fastapi.testclient import TestClient

from Server.main import app


Parameter = TypedDict("Parameter", {"name": str, "in": str, "required": bool, "schema": dict[str, object]})


class MediaType(TypedDict):
    schema: dict[str, object]


class ResponseSpec(TypedDict, total=False):
    headers: dict[str, object]
    content: dict[str, MediaType]


class Operation(TypedDict):
    tags: list[str]
    security: list[dict[str, list[str]]]
    responses: dict[str, ResponseSpec]
    parameters: list[Parameter]


def test_swagger_and_openapi_contract() -> None:
    users = "/api/users"
    group = "/api/groups/{group_id}"
    archive = group + "/messages/{message_ref}"
    batch = group + "/epochs/{epoch}/messages"
    call = "/api/calls/{call_id}"
    voice = {
        (group + "/calls", "post"): ("200", "CallView"),
        (group + "/calls/active", "get"): ("200", "ActiveCalls"),
        (call + "/join", "post"): ("200", "VoicePeer"),
        (call + "/leave", "post"): ("204", None),
        (call + "/decline", "post"): ("204", None),
        (call + "/participants", "get"): ("200", None),
        (call + "/turn-credentials", "post"): ("200", "TurnCredentials"),
    }
    attachment_base = group + "/attachments"
    attachment = attachment_base + "/{attachment_id}"
    attachment_part = attachment + "/parts/{number}"
    attachment_content = attachment + "/content"
    attachment_routes = {
        (attachment_base, "get"): {"200"},
        (attachment_base, "post"): {"200", "409", "413", "415", "422"},
        (attachment, "get"): {"200", "404"},
        (attachment, "delete"): {"204", "404", "409"},
        (attachment_part, "put"): {"200", "404", "408", "409", "410", "413", "415", "422"},
        (attachment + "/complete", "post"): {"200", "404", "409", "410", "422"},
        (attachment_content, "get"): {"200", "206", "404", "416"},
    }
    expected: dict[tuple[str, str], tuple[str, set[int]]] = {
        (users + "/{user_id}", "put"): ("Users", {403, 404, 422}),
        (users, "get"): ("Users", set()),
        (users + "/{user_id}/key-packages/{package_id}", "put"): ("Users", {403, 404, 409, 422}),
        (group, "put"): ("Groups", {403, 409, 422}),
        (group + "/roster", "get"): ("Groups", {403, 404, 422}),
        (group + "/sender-identities", "get"): ("Groups", {403, 422}),
        (group + "/epochs/{epoch}", "put"): ("Groups", {403, 404, 409, 422}),
        (group + "/epochs/{epoch}/rotation", "post"): ("Groups", {403, 404, 409, 422}),
        (batch, "get"): ("Messages", {403, 404, 410, 422}),
        (group + "/messages/status", "get"): ("Messages", {403, 404}),
        (group + "/messages", "get"): ("Messages", {403, 404}),
        (archive, "put"): ("Messages", {403, 404, 409, 422}),
        (archive, "get"): ("Messages", {403, 404, 422}),
    }
    invitations = {
        (group + "/invitations", "post"): ("201", {200, 403, 404, 409, 422, 429}),
        (group + "/invitations/friends/{account_id}", "post"): ("201", {200, 403, 404, 409, 422, 429}),
        ("/api/invitations", "get"): ("200", {403, 422}),
        ("/api/invitations/{invitation_id}", "get"): ("200", {403, 404, 422}),
        ("/api/invitations/{invitation_id}/decision", "put"): ("200", {403, 404, 409, 422}),
        ("/api/invitations/{invitation_id}/claim", "post"): ("200", {403, 404, 409, 422}),
    }
    membership = {
        ("/api/membership-inbox", "get"): ("Membership", "200", {403}),
        ("/api/membership-inbox/{delivery_id}/ack", "put"): ("Membership", "204", {404, 409, 422}),
    }
    public = {
        "/api/registration-challenges": {"201", "404", "422", "429"},
        "/api/registrations": {"201", "404", "409", "422", "429"},
    }
    browser = {
        ("/api/browser/signup", "post"), ("/api/browser/signin", "post"),
        ("/api/browser/session", "get"), ("/api/browser/session/renew", "post"),
        ("/api/browser/device", "post"), ("/api/browser/devices", "get"),
        ("/api/browser/root-device", "put"), ("/api/browser/login-requests", "get"),
        ("/api/browser/login-requests/{request_id}/decision", "put"),
        ("/api/browser/login-history", "get"), ("/api/browser/login-history/{request_id}/ack", "put"),
        ("/api/browser/pending-login/{request_id}", "delete"), ("/api/browser/pending-login/exchange", "post"),
        ("/api/browser/devices/{device_id}", "delete"), ("/api/browser/signout", "post"),
        ("/api/browser/devices/{device_id}", "patch"),
        ("/api/browser/accounts", "get"),
    }
    group_access = {
        ("/api/groups", "get"), ("/api/groups/{group_id}/device-joins", "get"),
        ("/api/groups/{group_id}/device-joins", "post"), ("/api/groups/{group_id}/accounts/{account_id}", "delete"),
        ("/api/browser/devices/{device_id}/group-approval", "put"),
    }
    people = {
        ("/api/browser/discover", "get"): {"200", "401", "422"},
        ("/api/browser/friends", "get"): {"200", "401"},
        ("/api/browser/friend-requests", "get"): {"200", "401"},
        ("/api/browser/friend-requests", "post"): {"200", "401", "403", "404", "422"},
        ("/api/browser/friend-requests/{request_id}/decision", "put"): {"204", "401", "403", "404", "409", "422"},
    }
    history_path = "/api/browser/history/{username}"
    history = {
        (history_path + "/backup", "get"): {"200", "401", "403", "404", "422"},
        (history_path + "/backup", "put"): {"200", "401", "403", "409", "422"},
        (history_path + "/entries", "get"): {"200", "401", "403", "422"},
        (history_path + "/entries/{message_id}", "put"): {"204", "401", "403", "409", "422"},
    }
    pairing = {
        ("/api/browser/history-pairing", "post"): {"201", "401", "403", "422"},
        ("/api/browser/history-pairing/{pairing_id}", "get"): {"200", "401", "404", "422"},
    }
    with TestClient(app) as client:
        docs = client.get("/docs")
        assert docs.status_code == 200 and "/openapi.json" in docs.text
        schema = client.get("/openapi.json")
        assert schema.status_code == 200

    paths = cast(dict[str, dict[str, Operation]], schema.json()["paths"])
    assert {(path, method) for path, item in paths.items() for method in item} == (
        set(expected) | set(invitations) | set(membership) | {(path, "post") for path in public}
        | browser | set(history) | set(pairing) | set(people) | group_access | set(attachment_routes) | set(voice)
    )
    for path, statuses in public.items():
        op = paths[path]["post"]
        assert op["tags"] == ["Registration"]
        assert "security" not in op
        assert statuses <= op["responses"].keys()
    protected = {route: (tag, "200", errors) for route, (tag, errors) in expected.items()}
    protected.update({route: ("Invitations", code, errors) for route, (code, errors) in invitations.items()})
    protected.update(membership)
    for (path, method), (tag, code, errors) in protected.items():
        op = paths[path][method]
        assert op["tags"] == [tag]
        schemes = {name for option in op["security"] for name in option}
        assert schemes == {"HTTPBearer", "APIKeyCookie"}
        assert ({code, "401"} | {str(error) for error in errors}) <= op["responses"].keys()

    for path, method in browser:
        op = paths[path][method]
        assert op["tags"] == ["Browser"]
        if path.endswith(("/signup", "/signin")):
            assert "security" not in op
        else:
            assert op["security"] == [{"APIKeyCookie": []}]
    for (path, method), statuses in history.items():
        op = paths[path][method]
        assert op["tags"] == ["Personal history"]
        assert op["security"] == [{"APIKeyCookie": []}]
        assert statuses <= op["responses"].keys()
    for (path, method), statuses in pairing.items():
        op = paths[path][method]
        assert op["tags"] == ["History pairing"]
        assert op["security"] == [{"APIKeyCookie": []}]
        assert statuses <= op["responses"].keys()
    for (path, method), statuses in people.items():
        op = paths[path][method]
        assert op["tags"] == ["People"]
        assert op["security"] == [{"APIKeyCookie": []}]
        assert statuses <= op["responses"].keys()

    for (path, method), (success, model_name) in voice.items():
        op = paths[path][method]
        assert op["tags"] == ["Voice"]
        assert op["security"] == [{"APIKeyCookie": []}]
        assert {success, "401", "403", "404", "409", "422", "429", "503"} <= op["responses"].keys()
        assert "requestBody" not in op
        response_models = op["responses"]
        assert "Retry-After" in response_models["429"].get("headers", {})
        for error in ("401", "403", "404", "409", "422", "429", "503"):
            assert response_models[error].get("content", {})["application/json"]["schema"] == {
                "$ref": "#/components/schemas/VoiceError",
            }
        if model_name:
            assert response_models[success].get("content", {})[
                "application/json"]["schema"]["$ref"] == "#/components/schemas/" + model_name
        elif success == "204":
            assert "content" not in response_models[success]
        else:
            array = response_models[success].get("content", {})["application/json"]["schema"]
            assert array["type"] == "array" and array["items"] == {"$ref": "#/components/schemas/VoicePeer"}
    generation = next(p for p in paths[call + "/leave"]["post"]["parameters"] if p["name"] == "generation")
    assert generation["required"] and generation["schema"]["format"] == "uuid" and generation["in"] == "query"
    assert any(p["name"] == "relay_only" and p["schema"]["default"] is False
               for p in paths[call + "/turn-credentials"]["post"]["parameters"])
    assert any(p["name"] == "slot" and p["schema"]["default"] == 1
               for p in paths[group + "/calls"]["post"]["parameters"])
    for (path, method), statuses in attachment_routes.items():
        op = paths[path][method]
        assert op["tags"] == ["Attachments"]
        assert op["security"] == [{"APIKeyCookie": []}]
        assert statuses | {"401", "403", "429", "503"} <= op["responses"].keys()

    binary_type = "application/octet-stream"
    assert binary_type in schema.json()["paths"][attachment_part]["put"]["requestBody"]["content"]
    assert binary_type in schema.json()["paths"][attachment_content]["get"]["responses"]["206"]["content"]

    for method, model in (("put", "ArchiveReceipt"), ("get", "ArchivedMessageResponse")):
        param = next(p["schema"] for p in paths[archive][method]["parameters"] if p["name"] == "message_ref")
        if method == "put":
            assert param["type"] == "string" and param["format"] == "uuid"
        else:
            assert param["type"] == "integer" and param["exclusiveMinimum"] == 0
        assert schema.json()["paths"][archive][method]["responses"]["200"]["content"][
            "application/json"]["schema"]["$ref"] == "#/components/schemas/" + model

    epoch = next(p["schema"] for p in paths[batch]["get"]["parameters"] if p["name"] == "epoch")
    assert epoch["type"] == "integer" and epoch["minimum"] == 0
    assert schema.json()["paths"][batch]["get"]["responses"]["200"]["content"][
        "application/json"]["schema"]["$ref"] == "#/components/schemas/ArchiveBatch"
