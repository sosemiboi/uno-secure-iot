"""Builds docs/Learning_Guide.pdf for the Uno secure-IoT project.

Run:  python build_guide.py
Needs: reportlab. Uses the Windows Arial and Consolas fonts.
"""
import os

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (BaseDocTemplate, Frame, PageBreak,
                                PageTemplate, Paragraph, Preformatted, Spacer,
                                Table, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "Learning_Guide.pdf")
FONTS = r"C:\Windows\Fonts"

pdfmetrics.registerFont(TTFont("Body", os.path.join(FONTS, "arial.ttf")))
pdfmetrics.registerFont(TTFont("Body-B", os.path.join(FONTS, "arialbd.ttf")))
pdfmetrics.registerFont(TTFont("Body-I", os.path.join(FONTS, "ariali.ttf")))
pdfmetrics.registerFont(TTFont("Body-BI", os.path.join(FONTS, "arialbi.ttf")))
pdfmetrics.registerFont(TTFont("Mono", os.path.join(FONTS, "consola.ttf")))
pdfmetrics.registerFont(TTFont("Mono-B", os.path.join(FONTS, "consolab.ttf")))
pdfmetrics.registerFontFamily("Body", normal="Body", bold="Body-B",
                              italic="Body-I", boldItalic="Body-BI")
pdfmetrics.registerFontFamily("Mono", normal="Mono", bold="Mono-B",
                              italic="Mono", boldItalic="Mono-B")

INK = colors.HexColor("#1F2933")
ACCENT = colors.HexColor("#1D4E89")
MUTED = colors.HexColor("#52606D")
RULE = colors.HexColor("#CBD2D9")
CODEBG = colors.HexColor("#F3F5F7")
BOXES = {
    "plain": (colors.HexColor("#E8F1FB"), ACCENT, "In plain words"),
    "why": (colors.HexColor("#EAF6EE"), colors.HexColor("#1E6B3A"), "Why this matters for our project"),
    "warn": (colors.HexColor("#FDF2E6"), colors.HexColor("#9A4B00"), "Watch out"),
    "try": (colors.HexColor("#F2EEFA"), colors.HexColor("#5A3D99"), "Check yourself"),
}

S = {
    "title": ParagraphStyle("title", fontName="Body-B", fontSize=26, leading=32,
                            textColor=ACCENT, alignment=TA_CENTER, spaceAfter=10),
    "subtitle": ParagraphStyle("subtitle", fontName="Body", fontSize=13, leading=18,
                               textColor=MUTED, alignment=TA_CENTER),
    "h1": ParagraphStyle("h1", fontName="Body-B", fontSize=19, leading=24,
                         textColor=ACCENT, spaceBefore=0, spaceAfter=10),
    "h2": ParagraphStyle("h2", fontName="Body-B", fontSize=13.5, leading=18,
                         textColor=INK, spaceBefore=12, spaceAfter=5),
    "h3": ParagraphStyle("h3", fontName="Body-B", fontSize=11, leading=15,
                         textColor=ACCENT, spaceBefore=8, spaceAfter=3),
    "p": ParagraphStyle("p", fontName="Body", fontSize=10, leading=14.2,
                        textColor=INK, spaceAfter=6),
    "bul": ParagraphStyle("bul", fontName="Body", fontSize=10, leading=14,
                          textColor=INK, leftIndent=14, bulletIndent=3, spaceAfter=2.5),
    "cell": ParagraphStyle("cell", fontName="Body", fontSize=8.8, leading=11.5, textColor=INK),
    "cellh": ParagraphStyle("cellh", fontName="Body-B", fontSize=8.8, leading=11.5,
                            textColor=colors.white),
    "code": ParagraphStyle("code", fontName="Mono", fontSize=8.3, leading=10.6, textColor=INK),
    "boxt": ParagraphStyle("boxt", fontName="Body-B", fontSize=9.5, leading=13, spaceAfter=2),
    "boxp": ParagraphStyle("boxp", fontName="Body", fontSize=9.6, leading=13.4, textColor=INK),
    "toc1": ParagraphStyle("toc1", fontName="Body-B", fontSize=10.5, leading=15, leftIndent=0),
    "toc2": ParagraphStyle("toc2", fontName="Body", fontSize=9.5, leading=12.5, leftIndent=16,
                           textColor=MUTED),
}

story = []
_chapter = [0]


# ---------------------------------------------------------------- helpers
def H1(text):
    _chapter[0] += 1
    t = f"{_chapter[0]}. {text}"
    story.append(PageBreak())
    p = Paragraph(t, S["h1"])
    p._toc = (0, t)
    story.append(p)
    story.append(Table([[""]], colWidths=[17 * cm], rowHeights=[2],
                       style=[("LINEABOVE", (0, 0), (-1, -1), 1.2, ACCENT)]))
    story.append(Spacer(1, 6))


def H2(text):
    p = Paragraph(text, S["h2"])
    p._toc = (1, text)
    story.append(p)


def H3(text):
    story.append(Paragraph(text, S["h3"]))


def P(text):
    story.append(Paragraph(text, S["p"]))


def B(items):
    for it in items:
        story.append(Paragraph(it, S["bul"], bulletText="\u2022"))
    story.append(Spacer(1, 4))


def N(items):
    for i, it in enumerate(items, 1):
        story.append(Paragraph(it, S["bul"], bulletText=f"{i}."))
    story.append(Spacer(1, 4))


def CODE(text):
    pre = Preformatted(text.strip("\n"), S["code"])
    t = Table([[pre]], colWidths=[17 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), CODEBG),
        ("BOX", (0, 0), (-1, -1), 0.5, RULE),
        ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(t)
    story.append(Spacer(1, 8))


def BOX(kind, content, title=None):
    bg, fg, default_title = BOXES[kind]
    ts = ParagraphStyle("bt", parent=S["boxt"], textColor=fg)
    cells = [Paragraph(title or default_title, ts)]
    if isinstance(content, str):
        content = [content]
    for c in content:
        if c.startswith("- "):
            cells.append(Paragraph(c[2:], S["boxp"], bulletText="\u2022"))
        else:
            cells.append(Paragraph(c, S["boxp"]))
    t = Table([[cells]], colWidths=[17 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), bg),
        ("LINEBEFORE", (0, 0), (0, -1), 3, fg),
        ("LEFTPADDING", (0, 0), (-1, -1), 10), ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(Spacer(1, 3))
    story.append(t)
    story.append(Spacer(1, 9))


def TABLE(rows, widths=None):
    data = [[Paragraph(str(c), S["cellh"]) for c in rows[0]]]
    for r in rows[1:]:
        data.append([Paragraph(str(c), S["cell"]) for c in r])
    if widths:
        widths = [w * cm for w in widths]
    t = Table(data, colWidths=widths, repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), ACCENT),
        ("GRID", (0, 0), (-1, -1), 0.4, RULE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 3.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
    ]
    for i in range(1, len(data)):
        if i % 2 == 0:
            style.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#F7F9FA")))
    t.setStyle(TableStyle(style))
    story.append(t)
    story.append(Spacer(1, 9))


def SP(h=6):
    story.append(Spacer(1, h))


# ================================================================ CONTENT
# ---- cover
story.append(Spacer(1, 5 * cm))
story.append(Paragraph("Secure IoT on a 2 KB Microcontroller", S["title"]))
story.append(Paragraph("The Learning Guide", ParagraphStyle(
    "lg", parent=S["subtitle"], fontName="Body-B", fontSize=15, textColor=INK)))
story.append(Spacer(1, 14))
story.append(Paragraph(
    "Everything you need to understand, from scratch, to build standards-based "
    "secure Internet communication (CoAP, OSCORE and EDHOC) on an Arduino Uno", S["subtitle"]))
story.append(Spacer(1, 3 * cm))
story.append(Paragraph(
    "Companion to <font name='Mono'>BLUEPRINT.md</font>, which is the step-by-step build plan. "
    "This guide explains the <i>why</i> and the <i>how it works</i>; the blueprint says "
    "<i>what to build, in what order</i>.", S["subtitle"]))

# ---- how to use + TOC
story.append(PageBreak())
story.append(Paragraph("How to use this guide", S["h1"]))
P("You do not need to read this whole guide before starting. Read <b>Chapters 1 and 2</b> now: "
  "they explain the problem and the big picture. After that, read each chapter just before the "
  "milestone that needs it. The table below tells you which.")
TABLE([
    ["Milestone (from BLUEPRINT.md)", "Read first"],
    ["Before anything", "Ch. 1 (the problem), Ch. 2 (the big picture)"],
    ["M0: toolchain, bare-metal hello", "Ch. 3 (the chip), Ch. 4 (bare-metal C)"],
    ["M1-M2: SLIP, IPv4, ping", "Ch. 5 (networking)"],
    ["M3: UDP + CoAP server", "Ch. 5 (UDP part), Ch. 6 (CoAP)"],
    ["M4: crypto building blocks", "Ch. 7 (cryptography foundations)"],
    ["M5: OSCORE", "Ch. 8 (CBOR, COSE), Ch. 9 (OSCORE)"],
    ["M6: hardening", "Ch. 11 (security engineering)"],
    ["M7: random numbers", "Ch. 7.8 (randomness), Ch. 11"],
    ["M8: EDHOC", "Ch. 10 (public keys, P-256, EDHOC)"],
    ["M9: measuring and writing up", "Ch. 12 (doing it as research)"],
], [7, 10])
P("Coloured boxes appear throughout:")
BOX("plain", "A simpler restatement of the idea just explained, usually with an everyday analogy.")
BOX("why", "How the concept connects to the thing we are building.")
BOX("warn", "A common mistake, or something that causes real security bugs.")
BOX("try", "A question to test your understanding. If you can answer it, you are ready to move on.")
P("Words in the Glossary (Chapter 13) are explained there in one or two lines, in case you forget one.")
BOX("plain", "<b>Status (December 2026):</b> every milestone is now implemented in "
    "<font name='Mono'>firmware/</font>, tested against the official RFC test vectors and end to end against "
    "aiocoap in the QEMU emulator. Measured: 23.4 KB flash, 1975 B of the 2048 B RAM at peak, EDHOC "
    "handshake about 78 s on a real 16 MHz Uno, about 45 ms per OSCORE request. The paper "
    "(<font name='Mono'>docs/Uno_Secure_IoT_Paper.pdf</font>) reports the results; "
    "<font name='Mono'>Run_and_Test_Guide.pdf</font> in the parent folder gives every command. Read this guide to "
    "understand the code; the chapters still follow the order in which it was built.")

story.append(PageBreak())
story.append(Paragraph("Contents", S["h1"]))
toc = TableOfContents()
toc.levelStyles = [S["toc1"], S["toc2"]]
toc.dotsMinLevel = 0
story.append(toc)

# =================================================================== CH 1
H1("The Problem Statement")
P("This chapter explains, slowly and completely, what problem this project tackles, why it is a "
  "real problem, what other people have already done, and exactly what question we are trying to answer.")

H2("1.1 Tiny computers are everywhere")
P("The <b>Internet of Things (IoT)</b> means everyday objects that contain a small computer and talk to "
  "a network: temperature sensors in warehouses, soil-moisture sensors on farms, smart door locks, "
  "light bulbs, heart-rate monitors, factory machines, water meters. There are billions of them.")
P("Most of these objects do not contain a laptop-class processor. They contain a "
  "<b>microcontroller</b>: a whole computer (processor, memory, input/output) on one cheap chip. "
  "Microcontrollers are chosen because they cost very little, use very little power (some run for "
  "years on one battery) and are small. The price of that is that they have <b>very little memory "
  "and a slow processor</b>.")
TABLE([
    ["Device", "Working memory (RAM)", "Processor"],
    ["Typical laptop", "16 GB = 16,000,000 KB", "64-bit, several cores, about 3 GHz"],
    ["Raspberry Pi 4", "2-8 GB", "64-bit, 4 cores, 1.5 GHz"],
    ["ESP32 (popular Wi-Fi chip)", "about 520 KB", "32-bit, 240 MHz"],
    ["Nordic nRF52840 (used in IoT research)", "256 KB", "32-bit ARM Cortex-M4, 64 MHz"],
    ["<b>Arduino Uno (ATmega328P)</b>", "<b>2 KB</b>", "<b>8-bit, 16 MHz</b>"],
], [6, 5, 6])
BOX("plain", "Your laptop has about eight million times more working memory than the Arduino Uno. "
    "This page of text, saved as a plain file, would take roughly 2 KB. That is the Uno's entire "
    "working memory, shared between everything it does.")

H2("1.2 Why these devices need security")
P("When an IoT device sends a message over a network, anyone with access to that network path can "
  "potentially see it, change it, block it, or send fake messages that pretend to come from the device. "
  "This is not a theoretical worry:")
B(["In 2016 the <b>Mirai</b> botnet took over hundreds of thousands of poorly secured IoT devices "
   "(cameras, routers) and used them to knock major websites offline.",
   "A faked sensor reading can cause real physical harm: a fake \"temperature is fine\" message from a "
   "cold-storage sensor, a fake \"open\" command to a lock, a fake reading from a medical device.",
   "Private data (health readings, when someone is home) leaks if messages are readable."])
P("Security people describe what we want from a communication channel as a few separate properties:")
TABLE([
    ["Property", "Meaning", "Attack it stops"],
    ["Confidentiality", "Only the intended receiver can read the message", "Eavesdropping"],
    ["Integrity", "Any change to the message in transit is detected", "Tampering"],
    ["Authenticity", "The receiver can be sure who sent the message", "Impersonation (fake sender)"],
    ["Replay protection", "An old, genuine message cannot be re-sent later to trick the receiver",
     "Replay (e.g. re-sending yesterday's \"unlock\" command)"],
    ["Forward secrecy (bonus)", "Stealing a key today does not reveal past conversations",
     "Decrypting recorded old traffic after a key leak"],
], [3.4, 7.3, 6.3])

H2("1.3 How the normal Internet does it, and why that is too heavy")
P("When your browser shows a padlock, it is using <b>TLS</b> (Transport Layer Security). TLS gives all "
  "the properties above. Its datagram version, <b>DTLS</b>, is often used by IoT devices. The problem "
  "is size. TLS and DTLS involve a fairly long setup conversation (the <i>handshake</i>), certificates "
  "that can be kilobytes long, and buffers big enough to hold whole records.")
P("One published benchmark of a TLS 1.3 implementation on the nRF52840 chip measured about "
  "<b>21.7 KB of RAM</b>. That is more than ten times the Uno's entire memory. TLS is simply not an "
  "option for us.")

H2("1.4 The usual workaround: a gateway does the security")
P("Because tiny devices were assumed to be unable to do proper security, the common design is to "
  "put a bigger computer, a <b>gateway</b>, next to them. The tiny device talks to the gateway "
  "(often with weak or no protection), and the gateway talks securely to the Internet.")
CODE("""
   Tiny sensor ----(weak or no security)----> Gateway ====(TLS)====> Cloud server
                                                 ^
                              decrypts everything, sees all data,
                              holds the keys, single point of attack
""")
P("This works, but it has real weaknesses:")
B(["<b>Not end-to-end.</b> The gateway decrypts and re-encrypts everything, so it can read and change "
   "all data. If the gateway is hacked, everything is exposed.",
   "<b>The weak first hop.</b> The link between sensor and gateway may be unprotected.",
   "<b>Extra cost and complexity.</b> Another device to buy, power, update and secure.",
   "<b>Trust.</b> You have to trust whoever runs the gateway."])
BOX("plain", "It is like sending a letter in a transparent envelope to a post office, where a clerk "
    "reads it and then puts it into a locked box for the rest of the journey. The second part of the "
    "trip is safe, but the clerk saw everything, and anyone near your house could read it too.")

H2("1.5 The official statement we are challenging: RFC 7228")
P("The <b>IETF</b> (Internet Engineering Task Force) writes the technical standards of the Internet. "
  "Its documents are called <b>RFCs</b>. In 2014 it published <b>RFC 7228</b>, \"Terminology for "
  "Constrained-Node Networks\", which sorts small devices into classes by memory:")
TABLE([
    ["Class", "RAM (data)", "Flash (code)", "What the RFC expects"],
    ["Class 0 (C0)", "much less than 10 KiB", "much less than 100 KiB",
     "Most likely cannot talk to the Internet securely by itself; needs a helper (gateway/proxy)"],
    ["Class 1 (C1)", "about 10 KiB", "about 100 KiB",
     "Can use lightweight protocols (CoAP over UDP) and their security, as a full network peer"],
    ["Class 2 (C2)", "about 50 KiB", "about 250 KiB", "Can mostly run normal protocol stacks"],
], [2.6, 3.4, 3.4, 7.6])
P("The Arduino Uno, with 2 KB of RAM and 32 KB of flash, sits deep inside <b>Class 0</b>. About Class 0, "
  "RFC 7228 says such devices will most likely not have the resources to communicate directly with the "
  "Internet in a secure manner. It adds one interesting exception in brackets: "
  "<i>\"rare heroic, narrowly targeted implementation efforts notwithstanding\"</i>.")
BOX("why", "That bracket is our opening. The standard itself admits that a carefully targeted, heroic "
    "implementation might manage it. <b>This project is that effort</b>: a narrowly targeted "
    "implementation, carefully engineered, and measured honestly.")

H2("1.6 The lightweight standards that exist")
P("The IETF did design security protocols specifically for small devices. These are the ones we will "
  "implement:")
TABLE([
    ["Protocol", "What it does", "Analogy"],
    ["<b>CoAP</b> (RFC 7252)", "A tiny version of HTTP (the web's request/response language) for small "
     "devices: \"GET /temp\" gets an answer \"24.5\"", "A short postcard instead of a long letter"],
    ["<b>OSCORE</b> (RFC 8613)", "Encrypts and authenticates each CoAP message end to end, using keys both "
     "sides already share", "Putting each postcard in a locked, tamper-evident envelope"],
    ["<b>EDHOC</b> (RFC 9528)", "A very small handshake that lets two devices agree on fresh keys for "
     "OSCORE and prove who they are", "Two people meeting once to agree a secret code word"],
], [3.2, 8.8, 5])
P("Because OSCORE protects the message itself (not the connection), it stays protected even when it "
  "passes through proxies. That is exactly the end-to-end property the gateway design lacks.")

H2("1.7 What has been measured so far: the gap")
P("The main study of the cost of these protocols is <b>Hristozov et al., \"The Cost of OSCORE and "
  "EDHOC for Constrained Devices\"</b> (ACM CODASPY 2021). The authors wrote libraries called uOSCORE "
  "and uEDHOC and measured them on several 32-bit ARM microcontrollers. Key numbers:")
B(["OSCORE alone, with its cryptography: about <b>1.8 KB of RAM</b> on ARM Cortex-M chips.",
   "OSCORE together with EDHOC (from the project's later benchmarks on nRF52840): about "
   "<b>5.6-6.7 KB of RAM</b>.",
   "A 2026 paper on RISC-V chips notes that evaluations so far have focused almost entirely on "
   "ARM Cortex-M platforms."])
P("Plain CoAP (without security) has been run on an Arduino Uno before, and the elliptic-curve "
  "mathematics needed for key exchange has been implemented on the Uno's exact chip. But in our "
  "searches we found <b>no published implementation of OSCORE or EDHOC on an 8-bit chip with 2 KB of RAM</b>.")
BOX("warn", "\"We found none\" is not the same as \"none exists\". Before claiming to be first in any "
    "write-up, do a careful search on Google Scholar (terms like \"OSCORE AVR\", \"EDHOC 8-bit\", "
    "\"Class 0 secure CoAP\"). Until then, always write \"to our knowledge\".")

H2("1.8 The problem statement")
BOX("plain", [
    "<b>Problem statement.</b> Standards-based end-to-end security for IoT (CoAP with OSCORE, keyed "
    "by EDHOC) has only been demonstrated and measured on 32-bit devices with tens of kilobytes of "
    "RAM. The smallest class of devices, RFC 7228 Class 0, is assumed to be unable to secure its own "
    "Internet communication, and so must depend on gateways that break end-to-end security. It is "
    "not known whether, or at what cost, a Class 0 device can run these standards itself.",
    "<b>Our approach.</b> Build the complete stack from scratch on an Arduino Uno (8-bit, 2 KB RAM), "
    "verify it against the standards, and measure its memory, time and robustness."],
    title="The problem, in one box")

H2("1.9 Research questions and hypotheses")
TABLE([
    ["", "Question", "Our expectation (hypothesis)"],
    ["RQ1", "Can a standards-compliant OSCORE endpoint with pre-shared keys run on a 2 KB, 8-bit device? "
     "At what cost in RAM, flash and time?", "Yes. Our estimate is about 0.8-1.1 KB of RAM, because "
     "code designed for 2 KB from the start can share one buffer for everything."],
    ["RQ2", "Can EDHOC also fit, so the device needs no pre-shared keys at all? If not, what exactly "
     "breaks the budget?", "Uncertain. This is the real research question. Either answer is a result."],
    ["RQ3", "How do these costs compare with published 32-bit Cortex-M results?",
     "RAM far lower (by design); time per operation much higher (8-bit, 16 MHz, no crypto hardware)."],
], [1.3, 8, 7.7])

H2("1.10 Why it is hard")
B(["<b>2 KB of RAM for everything:</b> network buffers, keys, cryptography working space, and the "
   "stack (the memory functions use while running). One careless 256-byte array uses an eighth of it.",
   "<b>8-bit processor at 16 MHz:</b> adding two 32-bit numbers takes several instructions. "
   "Cryptography does millions of such operations.",
   "<b>No hardware help:</b> no crypto accelerator, no operating system, no network hardware, no "
   "memory protection. If the stack overflows, it silently corrupts other data.",
   "<b>Standards compliance:</b> it must work with other people's implementations, byte for byte. "
   "Shortcuts that break the standard do not count."])

H2("1.11 Scope: what is in and what is out")
TABLE([
    ["In scope", "Out of scope (and why)"],
    ["IPv4, ICMP, UDP, CoAP, OSCORE, EDHOC, all written by us", "TCP (CoAP runs over UDP, so TCP is not needed)"],
    ["A USB serial cable (SLIP) as the network link", "Radio links such as Wi-Fi or 802.15.4: the Uno has "
     "none. The layers above the link are identical, so the results still apply. Future work."],
    ["Network attackers: eavesdrop, modify, inject, replay", "Physical attacks on the chip (probing, power "
     "analysis): need lab equipment; noted as a limitation"],
    ["Measuring RAM, flash, time; testing against standards", "Battery life (the Uno is not a low-power board)"],
], [8.5, 8.5])
P("A fair objection is: \"a USB cable is not a real network\". The answer is that IP does not care "
  "what carries it. The same IP packets could travel over a radio. The hard parts (fitting IP, CoAP, "
  "OSCORE and EDHOC into 2 KB) are unchanged. We should still state this clearly in any write-up.")

H2("1.12 What we will deliver")
N(["Working firmware: a CoAP server on the Uno, protected by OSCORE, and (if it fits) keyed by EDHOC.",
   "Evidence it follows the standards: official test vectors pass, and it interoperates with aiocoap, "
   "an existing, independent implementation.",
   "Measurements: RAM, flash, time for each layer, compared with 32-bit results.",
   "If EDHOC does not fit: a precise, byte-level account of where the memory goes.",
   "A write-up: README, demo, and a short paper."])
BOX("try", ["- In your own words, why is a gateway not as good as end-to-end security?",
            "- Which RFC 7228 class is the Uno in, and why?",
            "- Which part of the project is certain to work, and which part is the real research?"])

# =================================================================== CH 2
H1("The Big Picture")
P("Before diving into each piece, here is how everything fits together, and what happens when the PC "
  "asks the Uno for its temperature.")

H2("2.1 Layers: the main idea of networking")
P("Networking is organised in <b>layers</b>. Each layer does one job and relies on the layer below it. "
  "When sending, each layer wraps the data from the layer above in its own small header, like putting "
  "a letter into an envelope, then that envelope into a bigger one. When receiving, each layer removes "
  "its own envelope and passes the contents up.")
CODE("""
  Layer              What it does                         Ours
  ---------------------------------------------------------------------------
  Application        the actual request/answer            CoAP "GET /temp" -> "24.5"
  Security           lock the message                     OSCORE (keys from EDHOC)
  Transport          deliver to the right program (port)  UDP, port 5683
  Network            deliver to the right device (IP)     IPv4 (+ ICMP for ping)
  Link               move bytes over one cable/radio      SLIP over the USB serial line
  Physical           electrical signals                   USB cable + the Uno's USB chip
""")
P("Wrapped up for sending, one secure CoAP request looks like this:")
CODE("""
 +------+----------------+-----------+------------------------------------------+------+
 | SLIP | IPv4 header    | UDP header| CoAP header + OSCORE option | encrypted  | SLIP |
 | (no  | 20 bytes:      | 8 bytes:  | (outer, readable)           | inner CoAP | END  |
 | start| from/to address| ports,    |                             | message +  | 0xC0 |
 | byte)| length, check  | length,   |                             | 8-byte tag |      |
 +------+----------------+-----------+------------------------------------------+------+
""")

H2("2.2 The life of one secure request")
P("Follow one request from the PC to the Uno and back:")
N(["The PC program (aiocoap) wants <font name='Mono'>GET /temp</font>.",
   "<b>OSCORE</b> on the PC takes the real request (method GET, path \"temp\"), encrypts it, and adds a "
   "tag that proves it has not been changed. It wraps the result in a harmless-looking outer CoAP "
   "message (a POST with an OSCORE option). An observer cannot see that you asked for the temperature.",
   "<b>UDP</b> adds ports (5683 is CoAP's port). <b>IPv4</b> adds addresses (PC 10.0.0.1, Uno 10.0.0.2).",
   "The bridge program <b>SLIP</b>-encodes the packet and writes it to the USB serial port.",
   "On the Uno, an interrupt stores each arriving byte; SLIP decoding rebuilds the packet.",
   "The Uno checks the IP header (is it for me? is the checksum right?), then UDP (is it port 5683?).",
   "CoAP parsing finds the OSCORE option. <b>OSCORE</b> on the Uno checks that the message is not a "
   "replay, rebuilds the nonce, checks the tag and decrypts. Any failure: the message is rejected.",
   "The decrypted inner request is <font name='Mono'>GET /temp</font>. The Uno reads its internal "
   "temperature sensor.",
   "The answer \"24.5\" is protected by OSCORE, wrapped in CoAP, UDP and IP (reusing the same buffer), "
   "SLIP-encoded and sent back.",
   "The PC unwraps it all and verifies the tag. The program prints 24.5."])
BOX("why", "Every numbered step is one module in the blueprint. Milestones M1-M3 build steps 3-6 and "
    "the plain CoAP part; M4-M6 build the OSCORE steps; M8 (EDHOC) is how the two sides got their "
    "shared keys in the first place.")

H2("2.3 Where EDHOC fits")
P("OSCORE needs both sides to share a secret (the <i>master secret</i>). There are two ways to get it:")
B(["<b>Phase 1, pre-shared:</b> we program the same secret into the PC and the Uno ourselves. "
   "Simple, and enough to prove OSCORE fits.",
   "<b>Phase 2, EDHOC:</b> the PC and the Uno exchange three short messages, prove who they are, and "
   "derive a brand-new secret together. No one needs to copy secrets by hand, and old conversations "
   "stay safe even if a long-term key later leaks."])

H2("2.4 The tools on each side")
TABLE([
    ["Side", "What runs there", "Written by"],
    ["Uno", "Firmware in C: SLIP, IPv4, ICMP, UDP, CoAP, OSCORE, crypto, EDHOC", "Us, from scratch"],
    ["PC", "Bridge (serial to network), test scripts, fuzzers", "Us, in Python"],
    ["PC", "aiocoap: an independent, standards-compliant CoAP/OSCORE/EDHOC client", "Other people (the reference)"],
    ["PC", "Wireshark: shows every packet, decodes CoAP and OSCORE", "Other people"],
], [2, 10, 5])
P("Testing against aiocoap matters a great deal. If our Uno and someone else's independent software "
  "understand each other perfectly, that is strong evidence we implemented the standards correctly, and "
  "did not just invent something that happens to talk to itself.")

# =================================================================== CH 3
H1("Inside the Arduino Uno")
P("To fit everything in 2 KB, you need to know exactly what the chip has and how its memory works.")

H2("3.1 What is on the board")
TABLE([
    ["Part", "What it is", "Why we care"],
    ["ATmega328P", "The main microcontroller. Runs our code.", "Everything we write runs here."],
    ["ATmega16U2", "A second small chip that converts USB to serial (UART).",
     "Our network link: USB on the PC side, plain serial bytes on the ATmega328P side."],
    ["16 MHz crystal", "The clock. 16 million ticks (cycles) per second.", "1 cycle = 62.5 ns. We measure time in cycles."],
    ["LED on pin 13", "A small LED wired to port B, pin 5.", "Our /led resource and debugging light."],
    ["Bootloader (Optiboot)", "A tiny program in the top 0.5 KB of flash that receives new programs over USB.",
     "It protects itself, so a bad upload cannot \"brick\" the board."],
], [3.3, 7, 6.7])

H2("3.2 The three kinds of memory")
TABLE([
    ["Memory", "Size", "Survives power-off?", "Used for", "Limits"],
    ["Flash", "32 KB (31.5 usable)", "Yes", "Our program code and constant tables", "About 10,000 rewrites (uploads)"],
    ["SRAM", "2 KB", "No", "Variables, buffers, the stack", "Unlimited writes, but tiny"],
    ["EEPROM", "1 KB", "Yes", "Small settings that must survive restarts (our sequence number)",
     "About 100,000 writes per byte; slow (about 3.3 ms per byte)"],
], [2, 2.8, 2.6, 5.4, 4.2])
P("The ATmega328P is a <b>Harvard architecture</b>: program memory (flash) and data memory (SRAM) are "
  "separate address spaces. A normal C pointer points into SRAM. Constants placed in flash with "
  "<font name='Mono'>PROGMEM</font> must be read with special functions such as "
  "<font name='Mono'>pgm_read_byte()</font>. This is how we keep big tables (like the AES S-box) out of "
  "precious RAM.")

H2("3.3 How the 2 KB of SRAM is laid out")
CODE("""
 address 0x0100                                                        address 0x08FF
   +--------+--------+--------------------------------------+--------------------+
   | .data  | .bss   |        free space                    |   <-- stack        |
   |globals |globals |  (heap would grow here ->; we never  |  grows DOWNWARD    |
   |with    |set to  |   use malloc, so no heap)            |  as functions call |
   |values  |zero    |                                      |  other functions   |
   +--------+--------+--------------------------------------+--------------------+
   \\______ static RAM ______/                                \\_ changes at run time _/
     (known at compile time:
      avr-size reports it)
""")
B(["<b>Static RAM</b> (.data and .bss): global and static variables. The compiler knows the exact "
   "size, and <font name='Mono'>avr-size</font> prints it.",
   "<b>The stack</b>: every function call uses some stack for its local variables and the return "
   "address. Its peak size depends on which functions call which, so the compiler cannot report it. "
   "If the stack grows down into the globals, data is silently corrupted. This is the most dangerous "
   "bug on this chip.",
   "<b>The heap</b> (<font name='Mono'>malloc</font>): we do not use it at all. With no heap, "
   "the worst case is predictable."])

H2("3.4 Measuring the stack: \"stack painting\"")
P("At start-up, before main runs, we fill all free RAM with a known pattern (say 0xAA). Later we scan "
  "from the bottom of the free area upwards and count how many bytes still hold 0xAA. Everything above "
  "that point was touched by the stack at some time. So <i>peak RAM use</i> = static RAM + "
  "(free area - untouched bytes).")
BOX("plain", "Like painting a floor before a party, then afterwards seeing how far the footprints "
    "reached. The unmarked paint shows where nobody walked.")

H2("3.5 Other features we will use")
B(["<b>UART</b> (serial port): sends and receives bytes on pins 0/1, connected to the USB chip. It "
   "can trigger an <i>interrupt</i> each time a byte arrives.",
   "<b>Timer1</b>: a 16-bit counter that ticks with the clock. We use it to time code in cycles.",
   "<b>Watchdog timer</b>: a separate timer running from its own built-in 128 kHz oscillator. If our "
   "code hangs and stops \"petting\" it, it resets the chip. We also use the tiny timing differences "
   "between its oscillator and the main crystal as a source of randomness (Chapter 7.8).",
   "<b>ADC</b> (analog-to-digital converter): it can measure the chip's <b>internal temperature "
   "sensor</b> (channel 8, with the internal 1.1 V reference) and the 1.1 V internal reference "
   "voltage itself, from which we can calculate the supply voltage. These give our /temp and /vcc "
   "resources real data without any extra hardware. (The temperature sensor is rough, off by several "
   "degrees, which is fine for a demo.)"])

H2("3.6 What \"8-bit\" really costs")
P("The processor works on 8 bits (one byte) at a time. Its 32 general registers are each one byte. "
  "Adding two 32-bit numbers takes four add instructions; multiplying them takes many more. "
  "Most instructions take one or two cycles, so at 16 MHz the chip does roughly 10-16 million simple "
  "operations per second. Cryptography written for 32-bit chips can be several times slower here.")
BOX("why", "This is why we prefer algorithms that work byte by byte (AES does) and why we will measure "
    "every crypto function in cycles. It is also why one P-256 operation (Chapter 10) takes about 20 seconds "
    "on the Uno: it does arithmetic on 256-bit numbers using 8-bit pieces, hundreds of millions of times.")
BOX("try", ["- Why can't avr-size tell you the peak stack use?",
            "- Where should the AES S-box (a 256-byte constant table) live, and how do you read it?",
            "- Why must our sequence number go in EEPROM and not SRAM?"])

# =================================================================== CH 4
H1("Bare-Metal C Essentials")
P("\"Bare metal\" means no operating system and no Arduino libraries: our C code talks directly to the "
  "chip's hardware. The Arduino library is easy, but it hides what it does and uses RAM we cannot spare "
  "(the Serial library alone reserves 128 bytes of buffers).")

H2("4.1 From C code to a running program")
CODE("""
  main.c, slip.c, ...  --avr-gcc-->  .o files  --link-->  firmware.elf  --objcopy-->  firmware.hex
                                                               |                          |
                                                          avr-size                    avrdude
                                                    (flash/RAM report)        (uploads over USB to
                                                                               the bootloader)
""")
P("A <font name='Mono'>Makefile</font> runs these steps, so you just type <font name='Mono'>make</font>, "
  "<font name='Mono'>make flash</font> and <font name='Mono'>make size</font>. Important compiler "
  "options: <font name='Mono'>-mmcu=atmega328p</font> (which chip), <font name='Mono'>-Os</font> "
  "(optimise for small size), <font name='Mono'>-flto</font> (optimise across files), and "
  "<font name='Mono'>-DF_CPU=16000000UL</font> (clock speed, needed for timing calculations).")

H2("4.2 Registers: how code controls hardware")
P("Hardware is controlled by special memory locations called <b>registers</b>. Writing bits to them "
  "switches things on and off. The LED on pin 13 is bit 5 of port B:")
CODE("""
#include <avr/io.h>

DDRB  |=  (1 << DDB5);     // Data Direction Register B: make pin PB5 an output
PORTB |=  (1 << PORTB5);   // set PB5 high  -> LED on
PORTB &= ~(1 << PORTB5);   // set PB5 low   -> LED off
PORTB ^=  (1 << PORTB5);   // toggle
""")
TABLE([
    ["Operation", "Meaning", "Example (x = 0b0000_1010)"],
    ["x | (1 &lt;&lt; n)", "set bit n", "x | (1 &lt;&lt; 0)  gives 0b0000_1011"],
    ["x &amp; ~(1 &lt;&lt; n)", "clear bit n", "x &amp; ~(1 &lt;&lt; 1) gives 0b0000_1000"],
    ["x ^ (1 &lt;&lt; n)", "flip bit n", "x ^ (1 &lt;&lt; 3) gives 0b0000_0010"],
    ["(x &gt;&gt; n) &amp; 1", "read bit n", "(x &gt;&gt; 3) &amp; 1 gives 1"],
], [4, 3.5, 9.5])

H2("4.3 Exact-size types")
P("Network protocols and cryptography care about exact numbers of bits. Always use the types from "
  "<font name='Mono'>&lt;stdint.h&gt;</font>: <font name='Mono'>uint8_t</font> (one byte, 0-255), "
  "<font name='Mono'>uint16_t</font>, <font name='Mono'>uint32_t</font>, and their signed versions. "
  "On AVR, a plain <font name='Mono'>int</font> is only 16 bits, which surprises people coming from PCs.")

H2("4.4 Byte order (endianness)")
P("A 16-bit number like 0x1234 is stored as two bytes. <b>Network protocols use big-endian</b> "
  "(\"network byte order\"): the most significant byte first, 0x12 then 0x34. The AVR stores numbers "
  "<b>little-endian</b> in memory: 0x34 then 0x12. So never copy a header field straight into a "
  "<font name='Mono'>uint16_t</font>; use small helper functions:")
CODE("""
static inline uint16_t get16(const uint8_t *p) { return ((uint16_t)p[0] << 8) | p[1]; }
static inline void     put16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xFF; }
""")

H2("4.5 Interrupts and volatile")
P("An <b>interrupt</b> is the hardware saying \"stop what you are doing, something happened\". The "
  "processor pauses the main code, runs a short function called an <b>ISR</b> (interrupt service "
  "routine), then continues. We use the UART receive interrupt so no incoming byte is ever missed:")
CODE("""
#include <avr/interrupt.h>

#define RX_SIZE 64                       // power of two, so we can wrap with a mask
static volatile uint8_t rx_buf[RX_SIZE];
static volatile uint8_t rx_head, rx_tail;

ISR(USART_RX_vect) {                     // runs every time a byte arrives
    uint8_t b = UDR0;                    // read the byte from the hardware
    uint8_t next = (rx_head + 1) & (RX_SIZE - 1);
    if (next != rx_tail) {               // drop the byte if the buffer is full
        rx_buf[rx_head] = b;
        rx_head = next;
    }
}
""")
P("This is a <b>ring buffer</b>: the ISR writes at the head, the main loop reads at the tail, and both "
  "wrap around. <font name='Mono'>volatile</font> tells the compiler that these variables can change "
  "at any moment (from the ISR), so it must not keep stale copies in registers.")
BOX("warn", "Keep ISRs very short. Never decrypt or parse packets inside an ISR; just store the byte "
    "and return. Long ISRs cause lost bytes and strange timing bugs.")

H2("4.6 Constants in flash")
CODE("""
#include <avr/pgmspace.h>

static const uint8_t sbox[256] PROGMEM = { 0x63, 0x7c, 0x77, /* ... */ };

uint8_t s = pgm_read_byte(&sbox[x]);     // NOT sbox[x], which would read RAM
""")

H2("4.7 Writing code that can be tested on the PC")
P("Most of our code (SLIP, IP, CoAP, CBOR, crypto, OSCORE) is pure computation: bytes in, bytes out. "
  "We write it so it does not touch hardware registers. Then the same .c file compiles with the PC's "
  "gcc and can be unit-tested there, quickly, with a debugger, before it ever goes on the Uno. Only a "
  "few files (uart.c, trng.c, resources.c) are AVR-specific. The flash-access macro is the one "
  "difference; a small header maps it to a normal array read on the PC.")
BOX("try", ["- What value does PORTB hold after PORTB = 0; PORTB |= (1 &lt;&lt; 5); ?",
            "- The bytes 0x16 0x33 arrive as a UDP port. What is the port number in decimal?",
            "- Why is it a bad idea to decrypt a message inside the UART ISR?"])

# =================================================================== CH 5
H1("Networking from the Ground Up")
P("This chapter covers the bottom of our stack: SLIP, IPv4, ICMP and UDP. Each is simpler than it "
  "sounds; each is a fixed layout of bytes with a few rules.")

H2("5.1 Packets and headers")
P("Data on a network travels in <b>packets</b>: chunks of bytes with a <b>header</b> in front. The header "
  "is a fixed layout: \"bytes 0-1 mean this, byte 2 means that\". To \"parse\" a header is to read "
  "those fields; to \"build\" one is to write them. Almost all of our networking code is reading and "
  "writing headers carefully, and checking that nothing is out of range.")

H2("5.2 SLIP: drawing lines between packets")
P("The serial line only carries a stream of bytes. If the Uno receives 300 bytes, how does it know where "
  "one packet ends and the next begins? <b>SLIP</b> (Serial Line IP, RFC 1055) solves this with one "
  "special byte, <b>END = 0xC0</b>, sent after every packet.")
P("But what if the packet itself contains 0xC0? Then it is <b>escaped</b>: replaced by two bytes. The "
  "escape byte ESC (0xDB) is itself escaped too:")
TABLE([
    ["Byte in the packet", "Sent on the wire as"],
    ["0xC0 (END)", "0xDB 0xDC"],
    ["0xDB (ESC)", "0xDB 0xDD"],
    ["anything else", "unchanged"],
    ["(end of packet)", "0xC0"],
], [8.5, 8.5])
CODE("""
 packet bytes : 45 00 C0 12 DB 07
 on the wire  : 45 00 DB DC 12 DB DD 07 C0
                      ^^^^^    ^^^^^    ^^ end of packet
""")
P("Decoding reverses it: on ESC, look at the next byte (DC means C0, DD means DB); on END, the packet "
  "is complete. Our decoder also enforces a maximum length and throws away bad frames.")
BOX("plain", "SLIP is like writing sentences without full stops, except that you invent one special "
    "symbol meaning \"end of sentence\", and a rule for what to write if that symbol appears in the text.")

H2("5.3 IPv4: addresses and delivery")
P("<b>IP</b> (Internet Protocol, RFC 791) gets a packet to the right device. Every IPv4 packet starts "
  "with a 20-byte header (we reject the rare longer headers with options):")
CODE("""
  byte  0       1         2       3
       +-------+---------+-----------------+
    0  |Ver|IHL|  DSCP   |  Total Length   |   Ver=4, IHL=5 (5 x 4 = 20 bytes) -> first byte 0x45
       +-------+---------+-----------------+
    4  |  Identification |Flags|Frag offset|   we drop fragments
       +-------+---------+-----------------+
    8  |  TTL  |Protocol | Header Checksum |   Protocol: 1 = ICMP, 17 = UDP
       +-------+---------+-----------------+
   12  |         Source address            |   e.g. 10.0.0.1 = 0A 00 00 01
       +-----------------------------------+
   16  |       Destination address         |   e.g. 10.0.0.2 = 0A 00 00 02
       +-----------------------------------+
   20  |  data (ICMP or UDP packet) ...
""")
P("Receiving rules for our stack: version must be 4; header length 20; total length must match what "
  "SLIP delivered; checksum correct; destination is our address; not a fragment. Anything else is "
  "dropped silently. To reply, swap source and destination, set TTL (64 is common), recompute the checksum.")

H3("The Internet checksum")
P("IP, ICMP and UDP all use the same simple checksum to detect corrupted bytes: treat the data as a "
  "series of 16-bit big-endian numbers, add them up, fold any carry above 16 bits back into the bottom "
  "(\"ones' complement\" addition), and invert all the bits. The receiver adds everything including "
  "the checksum; the result must be 0xFFFF.")
CODE("""
uint16_t inet_checksum(const uint8_t *p, uint16_t len, uint32_t sum) {
    while (len > 1) { sum += get16(p); p += 2; len -= 2; }
    if (len) sum += (uint16_t)p[0] << 8;          // odd last byte, padded with zero
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return ~sum;
}
""")
BOX("warn", "A checksum only catches accidental corruption. Anyone can change a packet and recompute "
    "the checksum. It gives zero security. Security comes from OSCORE's cryptographic tag.")

H2("5.4 ICMP: ping")
P("<b>ICMP</b> (RFC 792) carries network control messages. We only need <b>echo</b>, used by the "
  "<font name='Mono'>ping</font> command: a request is type 8, the reply is type 0, with the same "
  "identifier, sequence number and data copied back. Ping is our first proof that the whole IP path works.")
CODE("""
  ICMP echo:  | Type (8 req / 0 reply) | Code (0) | Checksum | Identifier | Sequence | data... |
""")

H2("5.5 UDP: ports")
P("IP delivers to a device; <b>UDP</b> (RFC 768) delivers to a specific program on that device, "
  "identified by a <b>port</b> number. CoAP uses port 5683. The UDP header is only 8 bytes:")
CODE("""
  | Source port (2) | Destination port (2) | Length (2) | Checksum (2) | data ... |
""")
P("The UDP checksum covers the UDP header and data plus a <b>pseudo-header</b>: the source and "
  "destination IP addresses, protocol number 17 and the UDP length. This catches packets delivered to "
  "the wrong address.")
P("UDP is <b>connectionless and unreliable</b>: each datagram is independent, and some may be lost. "
  "That suits tiny devices: no connection state to store, no retransmission buffers. CoAP adds its own "
  "simple reliability on top when it needs it (next chapter).")
BOX("why", "Why not TCP? TCP needs per-connection state, retransmission buffers and a complex state "
    "machine. CoAP was designed for UDP precisely to avoid that cost on small devices.")

H2("5.6 Using one buffer for everything")
P("A key RAM-saving trick: the Uno keeps <b>one packet buffer</b> (about 160-200 bytes). SLIP decodes "
  "into it; IP, UDP and CoAP parse it in place; OSCORE decrypts in place; the reply is built in the same "
  "buffer (swap addresses, rewrite the payload); then SLIP encodes it straight out of the buffer, byte "
  "by byte, without a second copy. No layer ever makes its own copy of the packet.")
BOX("try", ["- SLIP-encode the bytes C0 DB C0. What goes on the wire?",
            "- A packet arrives with first byte 0x46. Should we accept it? Why not?",
            "- Why must the reply's IP checksum be recomputed even if we only swapped addresses?"])

# =================================================================== CH 6
H1("CoAP: the Web Protocol for Tiny Devices")
H2("6.1 The REST idea")
P("The web is built on a simple pattern: there are <b>resources</b> identified by a path (like "
  "<font name='Mono'>/temp</font>), and a client uses <b>methods</b> to act on them: GET (read), "
  "PUT (replace), POST (create or process), DELETE (remove). The server answers with a <b>response "
  "code</b> (like \"2.05 Content\" for OK, \"4.04 Not Found\"). <b>CoAP</b> (RFC 7252) keeps this "
  "pattern but encodes it in a few bytes instead of HTTP's lines of text.")
TABLE([
    ["Our resource", "GET returns", "PUT"],
    ["/temp", "Internal temperature, e.g. \"24.5\"", "not allowed (4.05)"],
    ["/vcc", "Supply voltage in millivolts, e.g. \"4987\"", "not allowed (4.05)"],
    ["/led", "\"0\" or \"1\"", "\"1\" turns the LED on, \"0\" off"],
], [3, 8, 6])

H2("6.2 The message format")
CODE("""
   0                   1                   2                   3
  +---+---+-------+---------------+-------------------------------+
  |Ver| T |  TKL  |     Code      |          Message ID           |   4-byte fixed header
  +---+---+-------+---------------+-------------------------------+
  |  Token (0 to 8 bytes, length = TKL)                            |
  +---------------------------------------------------------------+
  |  Options (each: delta/length nibbles + value)                  |
  +---------------------------------------------------------------+
  |  0xFF (payload marker, only if a payload follows)              |
  |  Payload ...                                                   |
  +---------------------------------------------------------------+
""")
TABLE([
    ["Field", "Meaning"],
    ["Ver (2 bits)", "Always 1"],
    ["T, type (2 bits)", "0 = Confirmable (CON: please acknowledge), 1 = Non-confirmable (NON), "
     "2 = Acknowledgement (ACK), 3 = Reset (RST)"],
    ["TKL (4 bits)", "Token length, 0-8"],
    ["Code (8 bits)", "Written c.dd: 3 bits class, 5 bits detail. Requests: 0.01 GET, 0.02 POST, 0.03 PUT, "
     "0.04 DELETE. Responses: 2.04 Changed, 2.05 Content (0x45), 4.01 Unauthorized, 4.04 Not Found (0x84)"],
    ["Message ID (16 bits)", "Matches an ACK to its CON and detects duplicates"],
    ["Token", "Chosen by the client; the response repeats it so the client can match request and response"],
], [4, 13])

H2("6.3 Options and delta encoding")
P("Options carry things like the path (Uri-Path, option number 11), the format of the payload "
  "(Content-Format, 12) and, importantly for us, <b>OSCORE</b> (option 9). To save bytes, options are "
  "sorted by number and each one stores only the <b>difference</b> (delta) from the previous option's "
  "number. The first byte of each option holds two 4-bit fields: delta and length.")
TABLE([
    ["Nibble value", "Meaning"],
    ["0-12", "The value itself"],
    ["13", "One extra byte follows; real value = that byte + 13"],
    ["14", "Two extra bytes follow; real value = that 16-bit number + 269"],
    ["15", "Reserved (an error), except the whole byte 0xFF is the payload marker"],
], [4, 13])

H2("6.4 A complete example, byte by byte")
P("A confirmable <font name='Mono'>GET /temp</font> with message ID 0x1234 and no token:")
CODE("""
 40        Ver=1, T=0 (CON), TKL=0           ->  01 00 0000
 01        Code 0.01 = GET
 12 34     Message ID 0x1234
 B4        option delta 11 (Uri-Path), length 4
 74 65 6D 70   "temp"
                                            total: 9 bytes
""")
P("The Uno's answer, piggy-backed on the acknowledgement:")
CODE("""
 60        Ver=1, T=2 (ACK), TKL=0           ->  01 10 0000
 45        Code 2.05 = Content
 12 34     same Message ID (this is how the ACK matches)
 C0        option delta 12 (Content-Format), length 0  -> value 0 = text/plain
 FF        payload marker
 32 34 2E 35   "24.5"
""")
P("Compare with HTTP, where the same request is typically over a hundred bytes of text.")

H2("6.5 Reliability with CON and ACK")
P("UDP may lose packets. CoAP's fix is simple: a <b>Confirmable</b> request must be acknowledged; if "
  "the client does not get an ACK in time, it resends (with increasing waiting times). The server can "
  "put the response directly inside the ACK (\"piggy-backed\"), as in the example. The server remembers "
  "recent message IDs so that a resent request is not processed twice.")
BOX("why", "For us, CoAP is the application layer, and its options carry OSCORE. When OSCORE is used, "
    "the real method, path and payload are encrypted, and the outer message becomes a POST with an "
    "OSCORE option. You will see this in Chapter 9.")
BOX("try", ["- Decode this header: 50 02 00 07. What type, code and message ID is it?",
            "- A message has Uri-Path (11) then Content-Format (12). What delta does the second option store?",
            "- Why does the response copy the token?"])

# =================================================================== CH 7
H1("Cryptography Foundations")
P("This is the chapter to read slowly. Cryptography is a set of tools; OSCORE and EDHOC are recipes "
  "that combine them. You do not need to understand the deep mathematics, but you do need to know what "
  "each tool promises and what rules you must follow when using it.")

H2("7.1 Keys and the golden rule")
P("A <b>key</b> is a secret random number, for us usually 16 bytes (128 bits). Everything about the "
  "algorithms is public; only the key is secret. With 128 bits there are 2<super>128</super> possible "
  "keys, about 3.4 x 10<super>38</super>. Trying them all is impossible.")
BOX("warn", "Never invent your own cryptography, and never \"simplify\" a standard algorithm. We "
    "implement well-known algorithms exactly as specified and prove it with official test vectors "
    "(known inputs with known correct outputs).")

H2("7.2 Symmetric encryption and AES")
P("<b>Symmetric</b> means the same key locks and unlocks. <b>AES</b> (FIPS 197) is the standard "
  "symmetric cipher. It is a <b>block cipher</b>: it takes exactly 16 bytes of input and a key, and "
  "produces 16 bytes of scrambled output. With AES-128 it does 10 <b>rounds</b>, each made of four steps:")
TABLE([
    ["Step", "What it does (on a 4x4 grid of 16 bytes)"],
    ["SubBytes", "Replace each byte using a fixed 256-entry lookup table (the S-box). Creates confusion."],
    ["ShiftRows", "Rotate each row of the grid by a different amount. Spreads bytes across columns."],
    ["MixColumns", "Mix the four bytes of each column together with simple arithmetic."],
    ["AddRoundKey", "XOR the grid with a round key derived from the main key."],
], [3.2, 13.8])
P("The round keys come from the main key by a <b>key expansion</b>. Storing all 11 round keys takes "
  "176 bytes of RAM; we compute each one just before it is needed (\"on the fly\"), which needs only 16 "
  "bytes. That is a typical trade of a little time for a lot of RAM.")
BOX("plain", "AES is a very thorough blender with a lock. Put in 16 bytes and a key, get out 16 bytes "
    "that look completely random. Without the key you cannot predict or reverse it.")

H2("7.3 XOR, the most useful operation")
P("XOR (^) combines two bits: the result is 1 if they differ. Two key facts: "
  "<font name='Mono'>A ^ K ^ K = A</font> (XOR with the same value twice cancels), and if K is random, "
  "<font name='Mono'>A ^ K</font> looks random. So if both sides can produce the same random-looking "
  "<b>keystream</b> K, the sender sends <font name='Mono'>message ^ K</font> and the receiver XORs with K "
  "again to recover the message.")

H2("7.4 Modes: CTR for secrecy, CBC-MAC for integrity")
P("AES only handles 16 bytes. A <b>mode</b> says how to use it for longer messages.")
H3("CTR (counter) mode: encryption")
P("Encrypt a sequence of counter blocks (nonce + 1, nonce + 2, ...) with AES to make a keystream, and "
  "XOR it with the message. Nice properties: only AES <i>encryption</i> is ever needed (even to "
  "decrypt), and the message does not have to be a multiple of 16 bytes.")
H3("CBC-MAC: integrity")
P("Run AES over the message in a chain: encrypt block 1, XOR the result into block 2, encrypt, and so "
  "on. The final output depends on every byte of the message and on the key. Truncated to 8 bytes, "
  "it becomes the <b>tag</b> (also called a MAC, message authentication code). Without the key, "
  "nobody can produce a valid tag for a changed message.")

H2("7.5 AEAD and AES-CCM")
P("<b>AEAD</b> (Authenticated Encryption with Associated Data) bundles encryption and integrity into "
  "one operation. Its inputs and outputs:")
CODE("""
 ENCRYPT:  key, nonce, plaintext, associated_data   ->  ciphertext || tag
 DECRYPT:  key, nonce, ciphertext || tag, associated_data  ->  plaintext   OR   "FAIL"
""")
B(["The <b>plaintext</b> is encrypted (secret) and protected.",
   "The <b>associated data</b> (AAD) is <i>not</i> encrypted but <i>is</i> protected: if anyone changes "
   "it, decryption fails. OSCORE puts information here that must stay readable but must not be altered.",
   "If anything at all was changed, decryption returns FAIL and no plaintext. We then reject the message."])
P("<b>AES-CCM</b> (RFC 3610) is CTR mode + CBC-MAC combined. OSCORE's default algorithm is "
  "<b>AES-CCM-16-64-128</b>: a 2-byte length field (which leaves a 13-byte nonce), a 64-bit (8-byte) "
  "tag, and a 128-bit key.")

H2("7.6 The nonce: number used once")
P("The <b>nonce</b> is a 13-byte value that must be <b>different for every message encrypted with the "
  "same key</b>. It does not need to be secret or random, just never repeated. OSCORE builds it from a "
  "counter (the sequence number), so it is unique as long as the counter never goes backwards.")
BOX("warn", ["<b>Reusing a nonce with the same key is a catastrophe.</b> In CTR mode, two messages "
             "encrypted with the same nonce use the same keystream K. An attacker XORs the two "
             "ciphertexts: (A ^ K) ^ (B ^ K) = A ^ B. The key cancels out, and the plaintexts usually "
             "follow quickly. With CCM it can also break the integrity protection.",
             "This is why our sequence number must survive power loss (Chapter 11.4). If the Uno "
             "rebooted and started counting from zero again, it would reuse nonces."])

H2("7.7 Hash functions, HMAC and HKDF")
H3("SHA-256")
P("A <b>hash function</b> turns any amount of data into a fixed-size \"fingerprint\": SHA-256 "
  "(FIPS 180-4) always outputs 32 bytes. It is one-way (you cannot recover the input) and "
  "collision-resistant (you cannot find two inputs with the same output). Change one bit of the input "
  "and the output changes completely. It processes data in 64-byte blocks and keeps about 100 bytes "
  "of state, so it can hash a long message piece by piece (\"incrementally\").")
H3("HMAC")
P("<b>HMAC</b> (RFC 2104) is a keyed hash: <font name='Mono'>HMAC(key, message)</font>. Only someone "
  "with the key can compute it. It is built from two SHA-256 runs: "
  "<font name='Mono'>H((K ^ opad) || H((K ^ ipad) || message))</font>, where ipad and opad are fixed constants.")
H3("HKDF: making many keys from one secret")
P("<b>HKDF</b> (RFC 5869) turns one secret into as many separate keys as you need, in two steps:")
CODE("""
 Extract:  PRK  = HMAC(salt, input_secret)                 (concentrate the randomness)
 Expand:   T(1) = HMAC(PRK, info || 0x01)
           T(2) = HMAC(PRK, T(1) || info || 0x02)  ...     (stretch to the needed length)
           output = first L bytes of T(1) || T(2) || ...
""")
P("The <b>info</b> label makes each output different: the same master secret with info "
  "\"sender key\" and with info \"recipient key\" gives two unrelated keys. OSCORE uses exactly this.")
BOX("plain", "HKDF is a key factory. Feed it one good secret, ask for \"the key for direction A\", "
    "\"the key for direction B\", \"the IV\", and it hands out independent-looking keys for each, "
    "always the same ones for the same request.")

H2("7.8 Randomness")
P("EDHOC needs <b>truly unpredictable</b> numbers for its temporary (ephemeral) keys. The C function "
  "<font name='Mono'>rand()</font> is useless for this: it produces a predictable sequence. We need a "
  "physical source of unpredictability.")
P("The Uno has two clocks that are not synchronised: the precise 16 MHz crystal and the watchdog's "
  "rough 128 kHz internal oscillator, whose speed wobbles with temperature and electrical noise. "
  "If, each time the watchdog fires, we read the fast Timer1 counter, the lowest bit varies "
  "unpredictably. Collect many such bits, then <b>condition</b> them (hash with SHA-256) to remove bias. "
  "This is slow, around bits per second, not megabytes, but EDHOC needs only 32 random bytes per "
  "handshake. We verify the quality with statistical tests (NIST SP 800-22).")
BOX("warn", "Statistical tests can show randomness is bad; they cannot prove it is unpredictable. "
    "Our write-up must describe the entropy source, how we estimated it, and its limits.")
BOX("try", ["- What happens if one bit of an OSCORE ciphertext is flipped in transit?",
            "- Why may a nonce be public, but never repeated?",
            "- Why does CTR mode never need AES decryption?",
            "- What does the info parameter in HKDF do?"])

# =================================================================== CH 8
H1("CBOR and COSE")
P("OSCORE and EDHOC describe some of their internal structures using <b>CBOR</b>, and build on "
  "<b>COSE</b>. We need only small parts of each.")

H2("8.1 CBOR: binary JSON")
P("<b>CBOR</b> (RFC 8949) is like JSON (numbers, strings, arrays, maps) but encoded compactly in "
  "binary. Every item starts with one byte: the top 3 bits give the <b>major type</b>, the bottom 5 "
  "bits give a small value or say how many length bytes follow.")
TABLE([
    ["Major type", "Meaning", "Examples"],
    ["0", "unsigned integer", "10 = 0A; 24 = 18 18; 500 = 19 01 F4"],
    ["1", "negative integer (-1 minus n)", "-1 = 20; -10 = 29"],
    ["2", "byte string", "h'' (empty) = 40; h'0102' = 42 01 02"],
    ["3", "text string", "\"Key\" = 63 4B 65 79"],
    ["4", "array", "[1, h''] = 82 01 40"],
    ["5", "map", "{1: 2} = A1 01 02"],
    ["7", "simple values", "false = F4, true = F5, null = F6"],
], [2.5, 5, 9.5])
P("Low 5 bits: 0-23 mean the value itself; 24 means one more byte follows; 25 two bytes; 26 four "
  "bytes; 27 eight bytes. So the initial byte 0x19 = type 0, \"two bytes follow\", and 0x63 = type 3 "
  "(text) of length 3.")
P("Example from OSCORE key derivation, the info array <font name='Mono'>[h'', null, 10, \"Key\", 16]</font>:")
CODE("""
 85          array of 5 items
 40          h''            (empty byte string: here, an empty Sender ID)
 F6          null           (no ID Context)
 0A          10             (the algorithm number for AES-CCM-16-64-128)
 63 4B 65 79 "Key"
 10          16             (we want 16 bytes of output)
""")

H2("8.2 COSE: the envelope format")
P("<b>COSE</b> (RFC 9052/9053) is a standard set of CBOR-based formats for signed and encrypted "
  "objects. OSCORE uses the simplest one, <b>COSE_Encrypt0</b>: one recipient, key already known. "
  "What matters for us is how COSE builds the AEAD's associated data, a CBOR array called "
  "<b>Enc_structure</b>:")
CODE("""
 Enc_structure = [ "Encrypt0",   h'' ,   external_aad ]
                   context text  (empty protected header in OSCORE)   (bytes supplied by OSCORE)
""")
P("We never need a general CBOR library. We write tiny functions to emit the exact few shapes we need "
  "(an array header, a byte string, a small integer, a text string) and to parse the few shapes EDHOC "
  "sends us.")
BOX("try", ["- Encode the CBOR text string \"IV\".",
            "- What is 0x82 0x0A 0x41 0x05 as CBOR?"])

# =================================================================== CH 9
H1("OSCORE in Detail")
P("OSCORE (Object Security for Constrained RESTful Environments, RFC 8613) protects CoAP messages "
  "end to end. This chapter explains exactly what our oscore.c will do.")

H2("9.1 What OSCORE protects")
P("OSCORE splits a CoAP message into parts:")
TABLE([
    ["Part", "Treatment", "Examples"],
    ["Inner (Class E)", "Encrypted and integrity-protected", "Real method code (GET), Uri-Path (\"temp\"), "
     "Content-Format, the payload"],
    ["Outer, protected (Class I)", "Readable, but integrity-protected (via the AAD)", "Few or none in our case"],
    ["Outer (Class U)", "Readable and changeable (proxies need them)", "Uri-Host, Proxy-Uri, the outer "
     "header, and the OSCORE option itself"],
], [3.8, 5.2, 8])
P("The protected message looks like an ordinary CoAP POST with an OSCORE option, and its payload is "
  "encrypted. An observer sees that <i>some</i> request happened, but not which resource or what data.")

H2("9.2 The security context")
P("Each side keeps a <b>security context</b>: everything it needs to protect and verify messages.")
TABLE([
    ["Part", "Contents"],
    ["Common", "AEAD algorithm (10 = AES-CCM-16-64-128), HKDF (SHA-256), Master Secret, Master Salt "
     "(optional), ID Context (optional), and the derived <b>Common IV</b> (13 bytes)"],
    ["Sender", "Sender ID (short, often 0-1 bytes), derived <b>Sender Key</b> (16 bytes), "
     "<b>Sender Sequence Number</b> (counter for nonces)"],
    ["Recipient", "Recipient ID, derived <b>Recipient Key</b>, <b>Replay Window</b> (which sequence "
     "numbers from the other side were already seen)"],
], [3, 14])
P("The PC's Sender ID is the Uno's Recipient ID and the other way round, so each direction has its own key.")

H2("9.3 Deriving the keys")
P("At boot, the Uno derives three values with HKDF-SHA256, from the Master Secret (input secret) and "
  "the Master Salt (salt):")
CODE("""
 info = [ id, id_context, alg_aead, type, L ]        (CBOR array, see Chapter 8)

 Sender Key    = HKDF(salt, secret, info = [Sender ID,    ctx, 10, "Key", 16], 16 bytes)
 Recipient Key = HKDF(salt, secret, info = [Recipient ID, ctx, 10, "Key", 16], 16 bytes)
 Common IV     = HKDF(salt, secret, info = [h'',          ctx, 10, "IV",  13], 13 bytes)
""")
P("RFC 8613 Appendix C gives test vectors: example secrets and IDs with the exact keys and IV that must "
  "come out. Passing them is our proof that this step is right.")

H2("9.4 The Partial IV and the nonce")
P("Each request carries the sender's current sequence number, encoded in as few bytes as possible. "
  "This is the <b>Partial IV</b> (PIV): sequence number 5 is sent as the single byte 05. The sender then "
  "increments its sequence number, so the next request gets 06. The 13-byte nonce is built from the "
  "PIV and the sender's ID, then mixed with the Common IV:")
CODE("""
 +------------+--------------------------------+---------------------------+
 | 1 byte:    | ID_PIV, left-padded with zeros | PIV, left-padded with     |
 | length of  | to 7 bytes                     | zeros to 5 bytes          |
 | ID_PIV     |                                |                           |
 +------------+--------------------------------+---------------------------+
                                  XOR
 +-------------------------------------------------------------------------+
 |                           Common IV (13 bytes)                          |
 +-------------------------------------------------------------------------+
                                   =
                              AEAD nonce (13 bytes)
""")
P("Because each sender's ID differs and each sender's sequence number only goes up, no nonce is ever "
  "used twice with the same key.")

H2("9.5 The associated data (AAD)")
P("The AAD binds the ciphertext to its context, so an attacker cannot move a valid ciphertext to a "
  "different request. It is the COSE Enc_structure, whose external_aad is this CBOR array:")
CODE("""
 aad_array = [ 1,              oscore_version
               [ 10 ],         algorithms: just the AEAD
               request_kid,    the Sender ID of whoever sent the request
               request_piv,    the Partial IV of the request
               h'' ]           Class I options (none for us)

 AAD = CBOR( [ "Encrypt0", h'', bstr(CBOR(aad_array)) ] )
""")
P("Note that a <i>response</i> uses the <i>request's</i> kid and PIV in its AAD. That ties every "
  "response to exactly the request it answers.")

H2("9.6 The OSCORE option value")
CODE("""
  first byte:   0 0 0 h k n n n
                      | |  \\_/__ n: length of the Partial IV (0-5 bytes)
                      |  \\______ k: 1 if a kid (sender ID) follows
                       \\________ h: 1 if a kid context follows
  then: Partial IV (n bytes), [kid context length + bytes], kid (remaining bytes)

  Example request option value: 09 05 01      -> k=1, n=1, PIV = 05, kid = 01
  Typical response option:      (empty)       -> response reuses the request's nonce
""")

H2("9.7 Protecting a request, step by step")
N(["Take the original CoAP request. Build the <b>plaintext</b>: the real code byte (e.g. 0x01 GET), "
   "then the Class E options (Uri-Path \"temp\"), then 0xFF and the payload if there is one.",
   "Take the next sequence number as the PIV; increment the stored counter.",
   "Build the nonce (9.4) and the AAD (9.5).",
   "AES-CCM encrypt the plaintext with the Sender Key: output is ciphertext + 8-byte tag.",
   "Build the outer message: code POST (0.02), outer options plus the OSCORE option (9.6), payload = "
   "ciphertext + tag."])
H2("9.8 What the Uno does on receiving it")
N(["Find the OSCORE option; read the PIV and kid. Look up the security context by kid "
   "(an unknown kid gives error 4.01 Unauthorized).",
   "<b>Replay check:</b> has this PIV been seen before, or is it too old? If so, reject.",
   "Build the nonce and AAD; AES-CCM decrypt with the Recipient Key. If the tag does not match, reject "
   "(4.00 Bad Request). Only now mark the PIV as seen in the replay window.",
   "Parse the decrypted inner message as a normal CoAP request and handle it (read /temp).",
   "Protect the response: plaintext = inner code 2.05 + options + payload; by default use the "
   "<i>request's</i> nonce (no new PIV) with the Sender Key; outer code 2.04 Changed; empty OSCORE option.",
   "Send it."])
BOX("warn", "Mark a PIV as seen only <b>after</b> the tag has been verified. Otherwise an attacker "
    "could send junk with future PIVs and fill up the replay window, blocking genuine messages.")

H2("9.9 The replay window")
P("The Uno remembers the highest PIV it has accepted and a 32-bit bitmap of which of the 32 values "
  "just below it were seen. A new PIV that is higher moves the window up; one inside the window is "
  "accepted only if its bit is not set yet; one below the window is rejected. That costs about 8 bytes "
  "of RAM.")
BOX("why", "OSCORE is where our project's main claim lives. RFC 8613 test vectors prove each step is "
    "correct, and a successful exchange with aiocoap proves the whole thing is standard. Together they "
    "are the evidence behind \"standards-compliant OSCORE on a Class 0 device\".")
BOX("try", ["- An attacker records a valid protected request and resends it later. Which step stops it?",
            "- An attacker changes the outer Message ID. Is the request rejected? (Hint: is the Message "
            "ID in the plaintext or the AAD?)",
            "- Why may a response reuse the request's nonce without breaking the never-reuse rule?"])

# =================================================================== CH 10
H1("Public Keys, P-256 and EDHOC")
P("OSCORE needs a shared Master Secret. In Phase 1 we type it into both sides. EDHOC removes that need. "
  "To understand it, you need two ideas: Diffie-Hellman key exchange and authentication.")

H2("10.1 The key-distribution problem")
P("How can two devices that have never met agree a secret, when every message between them may be read "
  "by an attacker? It sounds impossible, but <b>public-key cryptography</b> solves it. Each party has a "
  "<b>private key</b> (kept secret) and a <b>public key</b> (can be shown to anyone), computed from the "
  "private key in a way that cannot be reversed.")

H2("10.2 Diffie-Hellman: the paint analogy")
CODE("""
   PC                                         Uno
   picks secret colour x                      picks secret colour y
   mixes with public base colour: G_X         mixes with public base colour: G_Y
              ---------- sends G_X ---------->
              <--------- sends G_Y -----------
   adds own secret x to G_Y                   adds own secret y to G_X
      = shared colour G_XY                       = shared colour G_XY      (the same!)

   An eavesdropper sees the base, G_X and G_Y, but cannot "unmix" paint to get x or y,
   so cannot make G_XY.
""")
P("Both sides end with the same shared secret without ever sending it. Real Diffie-Hellman uses "
  "mathematics where \"mixing\" is easy and \"unmixing\" is practically impossible.")

H2("10.3 Elliptic-curve Diffie-Hellman on P-256")
P("We use the elliptic curve <b>P-256</b> (also called secp256r1), the curve of EDHOC <b>cipher suite 2</b>. "
  "It was chosen over Curve25519 (suite 0) for a practical reason: the official EDHOC example trace for "
  "method 3 (RFC 9529 Section 3) and the EDHOC library used by aiocoap (lakers) both use suite 2, so every "
  "intermediate value of our implementation can be checked byte for byte, and we can talk to an "
  "independent implementation.")
P("A private key is a 32-byte number k; the public key is the point k*G on the curve, where G is a fixed "
  "base point. Computing a public key, or a shared secret, is one <b>scalar multiplication</b>. We do it "
  "with the <b>Montgomery ladder</b>: 256 steps, each one point addition and one point doubling, each of "
  "those about a dozen multiplications of 256-bit numbers modulo the prime p. Numbers are held as sixteen "
  "16-bit pieces (limbs) and multiplied with <b>Montgomery multiplication</b>, which avoids slow division. "
  "EDHOC sends only the x-coordinate of a point, so the y-coordinate is recovered with a square root "
  "(<b>point decompression</b>).")
P("Measured on the Uno's instruction set: one scalar multiplication is about 314 million clock cycles, "
  "<b>about 20 seconds</b> at 16 MHz. The working values (a few points of three 32-byte coordinates) need "
  "a few hundred bytes of stack.")
P("The ladder does the same operations whatever the key bits are, and swaps its two working points with "
  "a branch-free conditional swap. That makes it <b>constant-time</b>: its timing reveals nothing about "
  "the private key.")

H2("10.4 The missing piece: who am I talking to?")
P("Plain Diffie-Hellman has a weakness: an attacker in the middle can run one exchange with the PC and "
  "another with the Uno, and relay messages, reading everything. This is the <b>man-in-the-middle "
  "attack</b>. The fix is <b>authentication</b>: each side must prove it holds a long-term key the other "
  "side already trusts.")
P("In EDHOC <b>method 3</b> (the one we use), each side has a <b>static</b> (long-term) P-256 key "
  "pair (on P-256), and each knows the other's static public key in advance (identified by a short key ID). Each "
  "side proves its identity by mixing its static private key into the key derivation: only the real "
  "owner could compute the resulting MAC. No signatures are needed, so we skip a whole algorithm (EdDSA), "
  "saving flash and RAM.")

H2("10.5 Ephemeral keys and forward secrecy")
P("Besides the static keys, each side makes a brand-new <b>ephemeral</b> key pair for every handshake "
  "and throws it away afterwards. The session secret depends on the ephemeral keys. So even if a "
  "device's static key is stolen later, recorded old conversations cannot be decrypted: their ephemeral "
  "keys no longer exist anywhere. That is <b>forward secrecy</b>, and it is why EDHOC needs good random "
  "numbers (Chapter 7.8).")

H2("10.6 The EDHOC handshake")
P("EDHOC (RFC 9528) is three messages. The PC is the <b>Initiator</b>, the Uno the <b>Responder</b>. "
  "The messages travel as CoAP POSTs to the resource <font name='Mono'>/.well-known/edhoc</font>.")
CODE("""
  Initiator (PC)                                                 Responder (Uno)

  message_1: METHOD = 3, supported cipher suites,
             G_X (ephemeral public key), C_I (connection id)
     ------------------------------------------------------------>
                                         makes ephemeral y, G_Y
                                         G_XY = y * G_X       (shared ephemeral secret)
                                         G_RX = r * G_X       (proves Uno's static key r)
  message_2: G_Y, and an encrypted part containing
             C_R, ID_CRED_R (Uno's key id), MAC_2
     <------------------------------------------------------------
  checks MAC_2  -> the responder really is the Uno
  message_3: AEAD-encrypted: ID_CRED_I (PC's key id), MAC_3
     ------------------------------------------------------------>
                                         G_IY = y * G_I       (proves PC's static key)
                                         checks MAC_3  -> it really is the PC

  Both derive PRK_out, then the OSCORE Master Secret and Master Salt (EDHOC_Exporter).
  From here on: normal OSCORE.
""")
P("Throughout, both sides keep <b>transcript hashes</b> (TH_2, TH_3, TH_4): SHA-256 hashes of "
  "everything exchanged so far. Every key and MAC depends on them, so if an attacker changed any byte "
  "of any message, the MACs fail. We compute them incrementally, so we never need to store whole messages.")

H2("10.7 What it costs on the Uno")
TABLE([
    ["Work", "Count (Uno as responder, method 3)"],
    ["P-256 scalar multiplications", "4: make G_Y, compute G_XY, G_RX and G_IY (+1 point decompression)"],
    ["HKDF / HMAC / SHA-256", "Several derivations for keystream, MACs, keys, transcript hashes"],
    ["AEAD", "One decryption (message_3)"],
    ["Random bytes", "32 for the ephemeral private key"],
], [5, 12])
P("At about 20 seconds per scalar multiplication, the whole handshake takes about 78 seconds on the Uno "
  "(58 s for message_1, 20 s for message_3). That is acceptable because it runs once; afterwards each "
  "OSCORE message costs about 45 ms of cryptography. The Uno answers the slow requests with an empty "
  "CoAP ACK first, so the PC does not retransmit while it waits. The real question is RAM: "
  "the curve arithmetic, the hash state, keys and the message buffer must all fit alongside "
  "everything else. RFC 9529 provides full example traces: every intermediate value of complete "
  "handshakes, which we use to test each step on the PC first.")
BOX("why", "This is research question RQ2. If it fits, the Uno is fully standalone. If not, measuring "
    "exactly which buffer or function pushes it over 2 KB is still a precise, useful result.")
BOX("try", ["- Why can't an eavesdropper compute G_XY from G_X and G_Y?",
            "- What would go wrong if the Uno reused the same ephemeral key for every handshake?",
            "- Why does method 3 avoid needing digital signatures?"])

# =================================================================== CH 11
H1("Security Engineering on a Tiny Device")
P("Correct algorithms are not enough. Real security bugs usually come from how they are used. This "
  "chapter lists the dangers specific to our project.")

H2("11.1 The threat model")
P("A <b>threat model</b> says what the attacker can and cannot do. Ours:")
TABLE([
    ["The attacker can", "The attacker cannot (assumed)"],
    ["Read every packet on the link", "Touch the chip, probe its pins, or measure its power use"],
    ["Change, drop, delay, reorder or replay packets", "Break AES, SHA-256 or P-256 mathematically"],
    ["Send any packets they like, including malformed ones", "Read the Uno's memory directly"],
], [8.5, 8.5])

H2("11.2 Never trust input: bounds checks")
P("Every length field in every header comes from a possibly hostile sender. Before reading or writing "
  "any byte, check that it is inside the buffer. One missing check (\"the CoAP option says it is 200 "
  "bytes long, our buffer has 40 left\") and an attacker can overwrite memory. The 2020 AMNESIA:33 "
  "research found 33 vulnerabilities of exactly this kind in small embedded TCP/IP stacks.")

H2("11.3 Fail closed, and say little")
P("When anything is wrong, drop the packet or send a short error, and do not reveal why in detail. "
  "Never act on a message whose tag has not been verified.")

H2("11.4 Never reuse a nonce: persisting the sequence number")
P("The sequence number lives in RAM, which is wiped by power loss. Writing it to EEPROM on every "
  "message would wear the EEPROM out (about 100,000 writes) within hours of heavy use. RFC 8613 "
  "(Appendix B.1.1) gives the solution:")
N(["At boot, read the stored value S from EEPROM, and immediately store S + K (for example K = 64).",
   "Use sequence numbers from S upward, without writing to EEPROM.",
   "When the counter reaches S + K, store S + 2K, and so on.",
   "After a crash, the next boot starts at the stored value, which is always above anything used. Some "
   "numbers are skipped, which is harmless; none are ever reused."])
P("Writes happen once per K messages, so EEPROM wear drops by a factor of K. Our "
  "<font name='Mono'>seqstore.c</font> also keeps a write counter with a hard limit, as a safety net "
  "against bugs. RFC 8613 also describes how the server side must handle its replay window after a "
  "reboot; we follow that guidance.")

H2("11.5 Timing side channels")
P("If code takes a different amount of time depending on secret data, an attacker who measures response "
  "times may learn the secret. Two rules:")
B(["<b>Compare tags in constant time:</b> check all 8 bytes, accumulate differences with OR, and decide "
   "at the end. Never stop at the first wrong byte.",
   "<b>No branches or memory addresses that depend on secrets</b> in the P-256 code (the ladder uses a "
   "constant-time conditional swap)."])
P("An interesting point for the write-up: the AVR has no data cache, and reading a table from flash "
  "takes the same number of cycles whatever the address. So table-based AES, which leaks timing on "
  "PCs through the cache, does not leak this way on the Uno. Power analysis is a different matter "
  "(out of our threat model).")

H2("11.6 The watchdog")
P("If a bug or a malicious packet makes the code hang, the watchdog resets the chip after a short "
  "time. During fuzzing, the PC counts resets: zero resets is the goal.")

H2("11.7 Fuzzing")
P("<b>Fuzzing</b> means sending huge numbers of random and deliberately broken inputs to find crashes. "
  "We will generate malformed SLIP frames, IP headers with wrong lengths, CoAP options with absurd "
  "lengths, truncated OSCORE messages and invalid EDHOC messages (with scapy on the PC), send hundreds "
  "of thousands of them to the Uno, and check it never hangs, resets or replies wrongly. We will also "
  "fuzz the same C code on the PC, where tools can detect out-of-bounds memory access immediately.")
BOX("try", ["- Why is it dangerous to store the sequence number to EEPROM only every K messages "
            "without the \"store S + K first\" rule?",
            "- Why stop comparing a tag only after all bytes are checked?"])

# =================================================================== CH 12
H1("Doing It as Research")
P("The difference between a hobby project and a research result is <b>evidence</b>: clear claims, "
  "backed by verifiable tests and honest measurements.")

H2("12.1 Three kinds of evidence")
TABLE([
    ["Evidence", "What it proves", "How we get it"],
    ["Test vectors", "Each building block computes exactly what the standard specifies",
     "FIPS 197 (AES), RFC 3610 (CCM), FIPS 180-4 (SHA-256), RFC 5869 (HKDF), RFC 8613 App. C (OSCORE), "
     "RFC 9529 (P-256 values and complete EDHOC traces)"],
    ["Interoperability", "The whole system really speaks the standard",
     "Successful exchanges with aiocoap, an independent implementation; Wireshark decodes our packets"],
    ["Measurements", "The cost, honestly", "RAM, flash, time, robustness (below)"],
], [3, 5, 9])

H2("12.2 Measuring properly")
B(["<b>Flash per module:</b> <font name='Mono'>avr-nm --size-sort</font> lists every function's size.",
   "<b>RAM:</b> static from <font name='Mono'>avr-size</font>; peak stack by stack painting after a "
   "full workload (all resources, OSCORE, EDHOC handshake, fuzzing).",
   "<b>Time:</b> Timer1 counts cycles (62.5 ns each) around each function. Repeat many times; report "
   "the median and spread.",
   "<b>End-to-end latency:</b> time 1,000 requests from the PC; report median and 95th percentile.",
   "Record everything in <font name='Mono'>measurements/results.csv</font> with the git commit, so any "
   "number can be reproduced."])

H2("12.3 Threats to validity: be honest")
P("A good write-up lists its own weaknesses. Ours include:")
B(["The link is USB serial, not a radio (the protocol layers above are identical).",
   "The Uno is not a low-power device, so we do not report energy as if it were.",
   "Comparisons with Cortex-M numbers come from different hardware, compilers and code bases.",
   "Randomness quality is estimated, not proven.",
   "Physical attacks are out of scope."])

H2("12.4 Writing it up")
P("A typical short paper structure: Introduction (the problem, Chapter 1), Background (CoAP, OSCORE, "
  "EDHOC, RFC 7228), Design (memory plan, buffer sharing, key techniques), Implementation, Evaluation "
  "(the measurements), Discussion (what fits, what does not, why), Related Work, Conclusion. Start with "
  "an arXiv preprint; if the results are good, submit to an IoT security workshop.")

# =================================================================== CH 13
H1("Glossary")
gl = [
    ["AAD", "Associated data: protected against change by the AEAD, but not encrypted."],
    ["ADC", "Analog-to-digital converter: turns a voltage into a number."],
    ["AEAD", "Encryption that also detects tampering, in one operation (e.g. AES-CCM)."],
    ["AES", "The standard symmetric block cipher: 16-byte blocks, 128-bit keys for us."],
    ["avrdude", "PC program that uploads firmware to the Uno through its bootloader."],
    ["Big-endian", "Most significant byte first; the byte order used by network protocols."],
    ["Block cipher", "Encrypts fixed-size blocks (16 bytes for AES)."],
    ["Bootloader", "Small program on the chip that accepts new firmware over USB."],
    ["CBOR", "Compact binary data format, like binary JSON (RFC 8949)."],
    ["CCM", "AEAD mode combining CTR encryption and CBC-MAC integrity."],
    ["Checksum", "Simple error-detecting sum. Catches accidents, not attackers."],
    ["Class 0", "RFC 7228's smallest device class: well under 10 KiB RAM."],
    ["CoAP", "Constrained Application Protocol: compact HTTP-like protocol over UDP (RFC 7252)."],
    ["CON / ACK", "Confirmable CoAP message / its acknowledgement."],
    ["COSE", "CBOR Object Signing and Encryption (RFC 9052/9053)."],
    ["Diffie-Hellman", "Method for two parties to agree on a secret over a public channel."],
    ["EDHOC", "Ephemeral Diffie-Hellman Over COSE: small authenticated key exchange (RFC 9528)."],
    ["EEPROM", "Small memory that survives power-off; limited number of writes."],
    ["Endianness", "The order in which a multi-byte number's bytes are stored."],
    ["Ephemeral key", "Temporary key pair used for one handshake, then discarded."],
    ["Flash", "Program memory; survives power-off."],
    ["Forward secrecy", "Old sessions stay safe even if a long-term key leaks later."],
    ["Fuzzing", "Testing with large numbers of random or malformed inputs."],
    ["Harvard architecture", "Separate address spaces for program and data memory."],
    ["Hash", "One-way function producing a fixed-size fingerprint (SHA-256: 32 bytes)."],
    ["HKDF", "Derives several keys from one secret using HMAC (RFC 5869)."],
    ["HMAC", "Keyed hash: proves the sender knew the key (RFC 2104)."],
    ["ICMP", "Internet control messages; we use echo (ping)."],
    ["IETF / RFC", "The Internet's standards body / its numbered standard documents."],
    ["Interoperability", "Working correctly with someone else's independent implementation."],
    ["ISR", "Interrupt service routine: short function the hardware runs on an event."],
    ["kid", "Key identifier: in OSCORE, the sender's ID, sent so the receiver can find the right key."],
    ["MAC / tag", "Short value proving a message is unchanged and from a key holder."],
    ["Man-in-the-middle", "Attacker relaying and reading traffic between two parties."],
    ["Master Secret", "The shared secret from which OSCORE derives its keys."],
    ["Microcontroller", "Complete small computer on one chip."],
    ["Nonce", "Value that must never repeat with the same key (13 bytes in OSCORE)."],
    ["OSCORE", "Object Security for Constrained RESTful Environments (RFC 8613)."],
    ["Partial IV (PIV)", "The sender's sequence number, sent in the OSCORE option."],
    ["Port", "Number identifying a program on a device (CoAP: 5683)."],
    ["PROGMEM", "AVR keyword placing constants in flash instead of RAM."],
    ["Replay attack", "Re-sending a recorded genuine message."],
    ["Replay window", "Record of recently accepted sequence numbers, to reject replays."],
    ["Ring buffer", "Fixed-size buffer whose read and write positions wrap around."],
    ["SHA-256", "Standard hash function (FIPS 180-4)."],
    ["SLIP", "Serial Line IP: frames IP packets on a serial line (RFC 1055)."],
    ["SRAM", "The chip's working memory: 2 KB, cleared at power-off."],
    ["Stack painting", "Filling free RAM with a pattern to measure peak stack use."],
    ["Static key", "Long-term key pair identifying a device."],
    ["Test vectors", "Official inputs with known correct outputs, for checking implementations."],
    ["TLS / DTLS", "The standard Internet security protocols; too large for Class 0."],
    ["Transcript hash", "Running hash of all handshake messages; binds keys to the whole conversation."],
    ["UART", "Serial port hardware."],
    ["UDP", "Simple connectionless transport protocol (RFC 768)."],
    ["Watchdog", "Timer that resets the chip if the code stops responding."],
    ["P-256", "The NIST elliptic curve secp256r1; used by EDHOC cipher suite 2."],
    ["XOR", "Bitwise exclusive-or: 1 where bits differ. Applying the same XOR twice undoes it."],
]
TABLE([["Term", "Meaning"]] + gl, [4, 13])

# =================================================================== CH 14
H1("Reading List")
P("You do not need to read these cover to cover. Use them as references at the milestone that needs them.")
TABLE([
    ["Document", "What for", "Milestone"],
    ["RFC 7228", "Device classes; the problem statement", "Background"],
    ["ATmega328P datasheet (Microchip)", "Registers, UART, timers, watchdog, ADC, EEPROM", "M0 onward"],
    ["RFC 1055", "SLIP", "M1"],
    ["RFC 791, RFC 792", "IPv4, ICMP", "M2"],
    ["RFC 768, RFC 7252", "UDP, CoAP", "M3"],
    ["FIPS 197, RFC 3610", "AES, CCM (with test vectors)", "M4"],
    ["FIPS 180-4, RFC 2104, RFC 5869", "SHA-256, HMAC, HKDF (with test vectors)", "M4"],
    ["RFC 8949, RFC 9052, RFC 9053", "CBOR, COSE", "M5"],
    ["RFC 8613", "OSCORE (Appendix B.1.1 sequence numbers, Appendix C test vectors)", "M5, M6"],
    ["NIST SP 800-22", "Statistical randomness tests", "M7"],
    ["SEC 1 / FIPS 186-5", "Elliptic-curve arithmetic and the P-256 curve", "M8"],
    ["RFC 9528, RFC 9529", "EDHOC, EDHOC example traces", "M8"],
    ["Hristozov et al., \"The Cost of OSCORE and EDHOC for Constrained Devices\", ACM CODASPY 2021 "
     "(arXiv 2103.13832)", "The main comparison point", "M9"],
    ["Dunkels, \"Full TCP/IP for 8-Bit Architectures\", MobiSys 2003", "Classic design ideas for tiny "
     "network stacks (one shared buffer)", "M2-M3 (optional)"],
], [7, 7, 3])
BOX("plain", "All RFCs are free at rfc-editor.org. When an RFC and this guide disagree, the RFC is right. "
    "This guide simplifies some details to make the ideas clear.", title="A last note")


# ================================================================ BUILD
class Doc(BaseDocTemplate):
    def __init__(self, fn):
        super().__init__(fn, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm,
                         topMargin=2 * cm, bottomMargin=2 * cm,
                         title="Secure IoT on a 2 KB Microcontroller - Learning Guide",
                         author="uno_secure_iot")
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="f")
        self.addPageTemplates([PageTemplate(id="p", frames=[frame], onPage=self._decor)])

    @staticmethod
    def _decor(canv, doc):
        if doc.page == 1:
            return
        canv.saveState()
        canv.setFont("Body", 8)
        canv.setFillColor(MUTED)
        canv.drawString(2 * cm, 1.2 * cm, "Secure IoT on a 2 KB Microcontroller: Learning Guide")
        canv.drawRightString(A4[0] - 2 * cm, 1.2 * cm, str(doc.page))
        canv.setStrokeColor(RULE)
        canv.line(2 * cm, 1.5 * cm, A4[0] - 2 * cm, 1.5 * cm)
        canv.restoreState()

    def afterFlowable(self, f):
        toc_entry = getattr(f, "_toc", None)
        if toc_entry:
            level, text = toc_entry
            self.notify("TOCEntry", (level, text, self.page))


if __name__ == "__main__":
    Doc(OUT).multiBuild(story)
    print("wrote", OUT)
