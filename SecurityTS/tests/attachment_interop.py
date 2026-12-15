"""Public Python attachment peer for the Node interoperability tests."""

import sys
from io import BytesIO
from json import dumps
from uuid import uuid4

from SecurityPY import (
    AttachmentError, AttachmentIdentity, AttachmentLayout, AttachmentMetadata,
    decrypt_attachment, encrypt_attachment, parse_attachment_descriptor,
)

from .api_interop import document, json_object, text


def reply(data: dict[str, object]) -> dict[str, object]:
    operation = text(data["operation"])
    expected = AttachmentIdentity(text(data["group_id"]), text(data["attachment_id"]))
    if operation == "encrypt":
        plaintext = bytes.fromhex(text(data["plaintext"]))
        output = BytesIO()
        metadata = AttachmentMetadata(expected, "sample.png", "image/png", "image", AttachmentLayout(len(plaintext)))
        sender = encrypt_attachment(BytesIO(plaintext), output, metadata)
        return {"descriptor": sender.descriptor(str(uuid4())).to_wire(), "ciphertext": output.getvalue().hex()}
    if operation == "decrypt":
        try:
            descriptor = parse_attachment_descriptor(data["descriptor"])
            output = BytesIO()
            decrypt_attachment(BytesIO(bytes.fromhex(text(data["ciphertext"]))), output, descriptor, expected)
        except AttachmentError:
            return {"rejected": True}
        return {"plaintext": output.getvalue().hex()}
    raise ValueError("Unknown attachment interoperability operation")


if __name__ == "__main__":
    request = document(json_object(sys.stdin.buffer.read()))
    print(dumps(reply(request)))
