"""Crafted input of the HDF running example (thesis chapter 4, Table "The running example as an abstract execution").

networkTraffic.pcap (s0) holds two HTTP downloads:
  Connection 0 (c1) -> picture.bmp  (s1: IsPicture, IsBMP)
  Connection 1 (c2) -> invoice.docm (s2: IsArchive, IsWord; a VBA project -> HasMacros; no script)
invoice.docm stores the custom XML part customXml/item1.xml uncompressed, so its bytes are visible in the document:
  the XML-looking fragment (s3: IsXML) is that part; inside it, a base64 block (s4: IsBase64) decodes to a small PE
  (s5: IsPE) whose strings and imports look like a crypto stealer (ContainsDomain(s5, "http://SomeMaliciousExample.net"),
  UsesCryptoWallets, UsesNetworkAPIs), so the chapter's verdict rule derives HasMaliciousness(s5) @ 0.75.

Nothing here is executable malware: the PE only calls ExitProcess.

usage: python make_running_example.py <out-dir>
Writes the files above and running_example.json (the byte ranges the UI test selects).
"""
import base64
import io
import json
import os
import struct
import sys
import zipfile

MALICIOUS_URL = "http://SomeMaliciousExample.net"


def bmp_2x2() -> bytes:
    pixels = b"\x00\x00\xff" * 2 + b"\x00\x00" + b"\xff\x00\x00" * 2 + b"\x00\x00"  # rows padded to 4 bytes
    info = struct.pack("<IiiHHIIiiII", 40, 2, 2, 1, 24, 0, len(pixels), 2835, 2835, 0, 0)
    header = struct.pack("<2sIHHI", b"BM", 14 + len(info) + len(pixels), 0, 0, 14 + len(info))
    return header + info + pixels


def stealer_pe() -> bytes:
    """PE32: imports ws2_32!connect, ws2_32!send and kernel32!ExitProcess; strings of a crypto stealer."""
    text_rva, rdata_rva = 0x1000, 0x2000
    rdata = bytearray(0x200)

    def put(offset, data):
        rdata[offset:offset + len(data)] = data

    names, off = {}, 0x80
    for name in ("connect", "send", "ExitProcess"):
        names[name] = rdata_rva + off
        entry = struct.pack("<H", 0) + name.encode() + b"\x00"
        entry += b"\x00" * (len(entry) & 1)
        put(off, entry)
        off += len(entry)
    put(0x0B0, b"ws2_32.dll\x00")
    put(0x0C0, b"kernel32.dll\x00")
    put(0x40, struct.pack("<III", names["connect"], names["send"], 0))  # import lookup tables
    put(0x50, struct.pack("<II", names["ExitProcess"], 0))
    put(0x60, struct.pack("<III", names["connect"], names["send"], 0))  # import address tables
    put(0x70, struct.pack("<II", names["ExitProcess"], 0))
    put(0x00, struct.pack("<IIIII", rdata_rva + 0x40, 0, 0, rdata_rva + 0x0B0, rdata_rva + 0x60))
    put(0x14, struct.pack("<IIIII", rdata_rva + 0x50, 0, 0, rdata_rva + 0x0C0, rdata_rva + 0x70))
    put(0x100, (MALICIOUS_URL + "/gate.php").encode() + b"\x00")
    put(0x140, b"%APPDATA%\\Electrum\\wallets\x00")
    put(0x160, b"wallet.dat\x00")

    text = bytearray(0x200)
    text[0:2] = b"\x6a\x00"  # push 0
    text[2:4] = b"\xff\x15"  # call [ExitProcess]
    text[4:8] = struct.pack("<I", 0x400000 + rdata_rva + 0x70)

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    dos[0x3C:0x40] = struct.pack("<I", 0x80)
    file_header = struct.pack("<HHIIIHH", 0x14C, 2, 0, 0, 0, 0xE0, 0x0102)
    dirs = [(0, 0)] * 16
    dirs[1] = (rdata_rva, 0x3C)  # two descriptors and the null one
    dirs[12] = (rdata_rva + 0x60, 0x18)
    optional = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
                           0x10B, 14, 0, 0x200, 0x200, 0, text_rva, text_rva, rdata_rva, 0x400000, 0x1000, 0x200,
                           6, 0, 0, 0, 6, 0, 0, 0x3000, 0x200, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    optional += b"".join(struct.pack("<II", rva, size) for rva, size in dirs)
    sections = struct.pack("<8sIIIIIIHHI", b".text", 0x200, text_rva, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    sections += struct.pack("<8sIIIIIIHHI", b".rdata", 0x200, rdata_rva, 0x200, 0x400, 0, 0, 0, 0, 0x40000040)
    headers = bytes(dos) + b"PE\x00\x00" + file_header + optional + sections
    headers += b"\x00" * (0x200 - len(headers))
    return headers + bytes(text) + bytes(rdata)


def fragment_and_base64_range(pe: bytes):
    """The XML-looking fragment (customXml/item1.xml) and the [start, end) range of the base64 block inside it."""
    encoded = base64.b64encode(pe).decode()
    lines = "\n".join(encoded[i:i + 76] for i in range(0, len(encoded), 76))
    head = '<?xml version="1.0" encoding="UTF-8"?>\n<config>\n<blob>\n'
    tail = "\n</blob>\n</config>\n"
    fragment = (head + lines + tail).encode()
    return fragment, (len(head), len(head) + len(lines))


def docm(fragment: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        def add(name, data, method=zipfile.ZIP_DEFLATED):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = method
            z.writestr(info, data)
        add("[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>'
            '<Override PartName="/word/document.xml" '
            'ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/></Types>')
        add("word/document.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            '<w:body><w:p><w:r><w:t>Invoice 2026-001</w:t></w:r></w:p></w:body></w:document>')
        add("word/vbaProject.bin", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 504)
        add("customXml/item1.xml", fragment, zipfile.ZIP_STORED)  # uncompressed: its bytes are visible in the document
    return out.getvalue()


def ip_checksum(header: bytes) -> int:
    s = sum(struct.unpack("!10H", header))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


class Capture:
    def __init__(self):
        self.records = []
        self.time = 1_767_225_600

    def packet(self, src, dst, sport, dport, seq, ack, flags, payload=b""):
        tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, bytes(src), bytes(dst))
        ip = ip[:10] + struct.pack("!H", ip_checksum(ip)) + ip[12:]
        frame = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + ip + tcp
        self.time += 1
        self.records.append(struct.pack("<IIII", self.time, 0, len(frame), len(frame)) + frame)

    def http_download(self, client_port, path, body, content_type):
        client, server = [10, 0, 0, 2], [93, 184, 216, 34]  # documentation addresses
        cseq, sseq = 1000, 5000
        self.packet(client, server, client_port, 80, cseq, 0, 0x02)
        self.packet(server, client, 80, client_port, sseq, cseq + 1, 0x12)
        cseq, sseq = cseq + 1, sseq + 1
        self.packet(client, server, client_port, 80, cseq, sseq, 0x10)
        request = f"GET /{path} HTTP/1.1\r\nHost: example.net\r\nUser-Agent: test\r\n\r\n".encode()
        self.packet(client, server, client_port, 80, cseq, sseq, 0x18, request)
        cseq += len(request)
        response = f"HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
        for i in range(0, len(response), 1400):
            chunk = response[i:i + 1400]
            self.packet(server, client, 80, client_port, sseq, cseq, 0x18, chunk)
            sseq += len(chunk)
        self.packet(server, client, 80, client_port, sseq, cseq, 0x11)
        self.packet(client, server, client_port, 80, cseq, sseq + 1, 0x11)

    def bytes(self) -> bytes:
        return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(self.records)


def main():
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)
    pe = stealer_pe()
    fragment, (b64_start, b64_end) = fragment_and_base64_range(pe)
    document = docm(fragment)
    fragment_offset = document.find(fragment)
    assert fragment_offset > 0, "the custom XML part must be stored uncompressed"
    capture = Capture()
    capture.http_download(49152, "picture.bmp", bmp_2x2(), "image/bmp")
    capture.http_download(49153, "invoice.docm", document, "application/vnd.ms-word.document.macroEnabled.12")
    files = {"networkTraffic.pcap": capture.bytes(), "invoice.docm": document, "picture.bmp": bmp_2x2(), "decoded.bin": pe}  # the PE, not named .exe
    for name, data in files.items():
        with open(os.path.join(out_dir, name), "wb") as f:
            f.write(data)
    ranges = {
        "fragment": {"offset": fragment_offset, "size": len(fragment)},  # s3, selected in s2 = invoice.docm
        "base64": {"offset": b64_start, "size": b64_end - b64_start},    # s4, selected in s3
    }
    with open(os.path.join(out_dir, "running_example.json"), "w") as f:
        json.dump(ranges, f, indent=2)
    print(json.dumps(ranges))


if __name__ == "__main__":
    main()
