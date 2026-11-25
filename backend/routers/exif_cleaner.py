import io
import os
from urllib.parse import quote

from fastapi import APIRouter, File, HTTPException, UploadFile
from fastapi.responses import StreamingResponse
from PIL import Image, ImageOps, UnidentifiedImageError
from PIL.ExifTags import GPSTAGS, TAGS

router = APIRouter(prefix="/exif", tags=["EXIF Cleaner"])

GPS_IFD_TAG = 0x8825   # GPSInfo
EXIF_IFD_TAG = 0x8769  # ExifOffset — здесь лежат DateTimeOriginal, параметры съёмки и т.п.
MAX_FILE_SIZE = 15 * 1024 * 1024  # 15 МБ (лимит тела запроса в Vercel ~4.5 МБ, локально больше)
Image.MAX_IMAGE_PIXELS = 50_000_000  # защита от «декомпрессионных бомб»

SAVE_FORMATS = {
    "JPEG": ("image/jpeg", "jpg"),
    "PNG": ("image/png", "png"),
    "WEBP": ("image/webp", "webp"),
    "GIF": ("image/gif", "gif"),
    "TIFF": ("image/tiff", "tiff"),
    "BMP": ("image/bmp", "bmp"),
}


def _to_degrees(value) -> float:
    d, m, s = (float(v) for v in value)
    return d + m / 60.0 + s / 3600.0


def decode_gps(gps_ifd: dict) -> dict:
    """GPS IFD → {latitude, longitude, altitude, ...} в читаемом виде."""
    gps = {}
    for key, val in gps_ifd.items():
        tag = GPSTAGS.get(key, str(key))
        try:
            if tag == "GPSLatitude":
                lat = _to_degrees(val)
                gps["latitude"] = round(-lat if gps_ifd.get(1) == "S" else lat, 7)
            elif tag == "GPSLongitude":
                lon = _to_degrees(val)
                gps["longitude"] = round(-lon if gps_ifd.get(3) == "W" else lon, 7)
            elif tag == "GPSAltitude":
                gps["altitude"] = round(float(val), 1)
            elif tag not in ("GPSLatitudeRef", "GPSLongitudeRef"):
                gps[tag] = val.decode("utf-8", "replace") if isinstance(val, bytes) else str(val)
        except (TypeError, ValueError, ZeroDivisionError):
            gps[tag] = str(val)
    return gps


def _stringify(value) -> str:
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace").strip("\x00 ")
        return text if text.isprintable() else f"<бинарные данные, {len(value)} байт>"
    return str(value)


def extract_exif(image: Image.Image) -> dict:
    """Извлекает EXIF, включая вложенные Exif IFD и GPS IFD."""
    exif = image.getexif()
    data = {}
    if not exif:
        return data

    for tag_id, value in exif.items():
        if tag_id in (GPS_IFD_TAG, EXIF_IFD_TAG):
            continue
        data[TAGS.get(tag_id, str(tag_id))] = _stringify(value)

    try:
        for tag_id, value in exif.get_ifd(EXIF_IFD_TAG).items():
            name = TAGS.get(tag_id, str(tag_id))
            if name in ("MakerNote", "UserComment") and isinstance(value, bytes) and len(value) > 64:
                continue  # длинные бинарные блоки производителя не показываем
            data[name] = _stringify(value)
    except (KeyError, ValueError):
        pass

    try:
        gps_ifd = exif.get_ifd(GPS_IFD_TAG)
        if gps_ifd:
            gps = decode_gps(gps_ifd)
            if gps:
                data["GPS"] = gps
    except (KeyError, ValueError):
        pass

    return data


async def _read_image(file: UploadFile) -> tuple[bytes, Image.Image]:
    if file.content_type and not file.content_type.startswith("image/"):
        raise HTTPException(status_code=400, detail="Файл должен быть изображением")
    content = await file.read(MAX_FILE_SIZE + 1)
    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="Файл слишком большой (максимум 15 МБ)")
    try:
        image = Image.open(io.BytesIO(content))
        image.load()
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as e:
        raise HTTPException(status_code=400, detail=f"Не удалось открыть изображение: {e}") from e
    return content, image


@router.post("/analyze")
async def analyze_image(file: UploadFile = File(...)):
    """Показывает, сколько информации «утекает» вместе с фотографией."""
    _, image = await _read_image(file)
    exif_data = extract_exif(image)

    privacy_risks = []
    gps = exif_data.get("GPS", {})
    if "latitude" in gps and "longitude" in gps:
        privacy_risks.append(
            f"📍 GPS-координаты: {gps['latitude']}, {gps['longitude']} — можно определить место съёмки"
        )
    elif gps:
        privacy_risks.append("📍 Обнаружены GPS-данные")
    date = exif_data.get("DateTimeOriginal") or exif_data.get("DateTime")
    if date:
        privacy_risks.append(f"📅 Дата и время съёмки: {date}")
    for tag, label in (("Make", "🏭 Производитель"), ("Model", "📷 Модель камеры"),
                       ("Software", "💻 ПО для обработки"), ("Artist", "👤 Автор"),
                       ("BodySerialNumber", "🔢 Серийный номер камеры")):
        if tag in exif_data:
            privacy_risks.append(f"{label}: {exif_data[tag]}")

    return {
        "filename": file.filename,
        "format": image.format,
        "size": image.size,
        "has_exif": bool(exif_data),
        "exif_count": len(exif_data),
        "exif_data": exif_data,
        "privacy_risks": privacy_risks,
        "risk_level": "высокий" if gps else "средний" if privacy_risks else "низкий",
    }


def strip_metadata(image: Image.Image) -> tuple[bytes, str, str]:
    """Пересобирает изображение из пикселей — без EXIF, XMP, ICC-комментариев и PNG text-чанков.

    Ориентация из EXIF предварительно применяется к пикселям, чтобы фото не «повернулось».
    Возвращает (байты, content-type, расширение).
    """
    fmt = (image.format or "PNG").upper()
    if fmt == "MPO":  # мультикадровый JPEG со смартфонов
        fmt = "JPEG"
    if fmt not in SAVE_FORMATS:
        fmt = "PNG"

    oriented = ImageOps.exif_transpose(image)
    clean = Image.new(oriented.mode, oriented.size)
    clean.paste(oriented)
    if oriented.mode == "P" and oriented.getpalette():
        clean.putpalette(oriented.getpalette())

    if fmt == "JPEG" and clean.mode not in ("RGB", "L", "CMYK"):
        clean = clean.convert("RGB")

    output = io.BytesIO()
    save_kwargs = {"quality": 95} if fmt in ("JPEG", "WEBP") else {}
    clean.save(output, format=fmt, **save_kwargs)
    content_type, ext = SAVE_FORMATS[fmt]
    return output.getvalue(), content_type, ext


@router.post("/clean")
async def clean_exif(file: UploadFile = File(...)):
    """Удаляет все метаданные и возвращает «чистый» файл (на сервере ничего не сохраняется)."""
    _, image = await _read_image(file)
    data, content_type, ext = strip_metadata(image)

    stem = os.path.splitext(os.path.basename(file.filename or "image"))[0] or "image"
    filename = f"cleaned_{stem}.{ext}"
    return StreamingResponse(
        io.BytesIO(data),
        media_type=content_type,
        headers={
            "Content-Disposition": f"attachment; filename=\"cleaned.{ext}\"; filename*=UTF-8''{quote(filename)}"
        },
    )
