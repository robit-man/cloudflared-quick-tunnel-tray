"""Render a Relay key locally without writing a copy to disk."""

import re
from io import BytesIO


def relay_qr_png(key: str) -> bytes:
    if not re.fullmatch(r"[0-9a-f]{64}", key):
        raise ValueError("Invalid Relay key")
    import qrcode
    from qrcode.image.pil import PilImage

    image = qrcode.make(key, image_factory=PilImage, box_size=9, border=4)
    with BytesIO() as png:
        image.save(png, format="PNG")
        return png.getvalue()


def relay_qr_text(key: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", key):
        raise ValueError("Invalid Relay key")
    import qrcode

    qr = qrcode.QRCode(border=4)
    qr.add_data(key)
    qr.make(fit=True)
    matrix = qr.get_matrix()
    if len(matrix) % 2:
        matrix.append([False] * len(matrix[0]))
    blocks = " ▄▀█"
    return "\n".join("".join(blocks[2 * upper + lower] for upper, lower in zip(matrix[row], matrix[row + 1]))
                     for row in range(0, len(matrix), 2))
