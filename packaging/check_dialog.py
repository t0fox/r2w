"""Проверка русских строк в заголовке Unicode-установщика NSIS до публикации."""
import lzma
from pathlib import Path
import struct
import sys


def check(path):
    data = path.read_bytes()
    marker = b"\xef\xbe\xad\xdeNullsoftInst"
    offset = data.index(marker) + len(marker)
    # Длина заголовка NSIS, длина блока и свойства потока SetCompressor /SOLID lzma.
    size, _, props, dictionary = struct.unpack_from("<IIBI", data, offset)
    if not 0 < size <= 4 << 20 or props != 0x5D or not 0 < dictionary <= 64 << 20:
        raise ValueError("Неизвестный формат заголовка NSIS")
    stream = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA1, "dict_size": dictionary}])
    header = stream.decompress(data[offset + 13:], max_length=size + 4)
    if len(header) != size + 4 or int.from_bytes(header[:4], "little") != size:
        raise ValueError("Повреждён заголовок NSIS")
    for caption in ("Установка R2W Desktop", "Выберите папку для установки панели и службы.",
                    "Выберите отдельную папку на локальном диске.", "Открыть R2W Desktop"):
        if caption.encode("utf-16le") not in header:
            raise ValueError(f"В установщике отсутствует строка «{caption}». Проверьте /INPUTCHARSET UTF8.")
    print("Текст мастера установки проверен.")


if __name__ == "__main__":
    check(Path(sys.argv[1]))
