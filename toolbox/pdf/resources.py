"""M5 resource boundary for WeasyPrint 70. No URL resolution or default opener."""
from base64 import b64decode, b64encode
from io import BytesIO

_IMAGES = {
    "data:image/png;base64,": ("PNG", "image/png"),
    "data:image/jpeg;base64,": ("JPEG", "image/jpeg"),
}


class ImageFetcher:
    # WeasyPrint 70 urls.fetch checks this on exceptions to skip a refused resource.
    _fail_on_errors = False

    def fetch(self, url, headers=None):
        prefix, _, payload = url.partition(",")
        image = _IMAGES.get(prefix + ",")
        if image is None or not payload:
            raise ValueError("unsupported PDF resource")
        data = b64decode(payload, validate=True)
        if b64encode(data).decode("ascii") != payload:
            raise ValueError("noncanonical image data")

        from PIL import Image
        from weasyprint.urls import URLFetcherResponse

        kind, mime = image
        # WeasyPrint can otherwise retry a mislabeled raster as SVG.
        with Image.open(BytesIO(data), formats=(kind,)) as raster:
            raster.load()
        return URLFetcherResponse(url, body=data, headers={"Content-Type": mime})

    __call__ = fetch
