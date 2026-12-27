"""Demo code for the evaluation. It is never run."""

from PIL import Image as Img  # import name differs from the package name, and is aliased


def thumbnail(path):
    with Img.open(path) as im:
        im.thumbnail((128, 128))
        return im
