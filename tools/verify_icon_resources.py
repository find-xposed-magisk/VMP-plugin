"""Check built icon resources without loading or running either plugin."""
from io import BytesIO
from pathlib import Path
import struct
import pefile
from PIL import Image

root = Path(__file__).resolve().parents[1]
expected_menu = (root / "assets/kozcrc-menu.png").read_bytes()
expected_sizes = {16, 20, 24, 32, 48, 64, 128, 256}
for binary in (root / "build/KozCRC.dp64", root / "build/x32/KozCRC.dp32"):
    pe = pefile.PE(str(binary))
    resources = {}
    for kind in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        for name in kind.directory.entries:
            for language in name.directory.entries:
                data = language.data.struct
                resources[(kind.id, name.id)] = pe.get_data(data.OffsetToData, data.Size)
    assert resources[(10, 103)] == expected_menu, f"Menu PNG mismatch: {binary}"
    group = resources[(14, 102)]
    reserved, kind, count = struct.unpack_from("<HHH", group)
    assert (reserved, kind, count) == (0, 1, 8)
    actual_sizes = set()
    for i in range(count):
        width, height, _, _, _, _, length, identifier = struct.unpack_from("<BBBBHHIH", group, 6 + 14 * i)
        width, height = width or 256, height or 256
        data = resources[(3, identifier)]
        assert len(data) == length
        frame = Image.open(BytesIO(data))
        assert frame.size == (width, height)
        assert frame.mode == "RGBA"
        actual_sizes.add(width)
    assert actual_sizes == expected_sizes
    assert resources[(3, struct.unpack_from("<H", group, 6 + 12)[0])] == expected_menu
    print(f"{binary.name}: menu PNG and all 8 ICO sizes verified")
