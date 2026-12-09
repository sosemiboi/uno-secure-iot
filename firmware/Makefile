# Uno secure IoT firmware.
#   make            build firmware.elf / firmware.hex and print sizes
#   make flash      upload to a real Uno     (make flash PORT=COM5)
#   make size       flash / RAM report per function
#   make clean
#
# AVR_BIN defaults to the avr-gcc that ships with the Arduino IDE.

LOCALAPP := $(subst \,/,$(if $(LOCALAPPDATA),$(LOCALAPPDATA),$(if $(USERPROFILE),$(USERPROFILE)/AppData/Local,$(HOME)/AppData/Local)))
AVR_BIN ?= $(LOCALAPP)/Arduino15/packages/arduino/tools/avr-gcc/7.3.0-atmel3.6.1-arduino7/bin
AVRDUDE_DIR ?= $(LOCALAPP)/Arduino15/packages/arduino/tools/avrdude/6.3.0-arduino17
PORT ?= COM3

CC      = "$(AVR_BIN)/avr-gcc"
OBJCOPY = "$(AVR_BIN)/avr-objcopy"
SIZE    = "$(AVR_BIN)/avr-size"
NM      = "$(AVR_BIN)/avr-nm"
AVRDUDE = "$(AVRDUDE_DIR)/bin/avrdude"

MCU    = atmega328p
CFLAGS = -mmcu=$(MCU) -DF_CPU=16000000UL -Os -flto -std=gnu99 -Wall -Wextra \
         -Wno-unused-parameter -ffunction-sections -fdata-sections -Iinclude
LDFLAGS = -mmcu=$(MCU) -Os -flto -Wl,--gc-sections

SRC = src/main.c src/plat_avr.c src/slip.c src/net.c src/coap.c src/oscore.c \
      src/edhoc.c src/cbor.c src/p256.c src/aes.c src/sha256.c src/keys.c

all: firmware.hex
	@$(SIZE) -C --mcu=$(MCU) firmware.elf

firmware.elf: $(SRC) include/*.h
	$(CC) $(CFLAGS) $(SRC) $(LDFLAGS) -o $@

firmware.hex: firmware.elf
	$(OBJCOPY) -O ihex -R .eeprom $< $@

size: firmware.elf
	@$(SIZE) -C --mcu=$(MCU) firmware.elf
	@$(NM) --size-sort -S -C firmware.elf | tail -30

flash: firmware.hex
	$(AVRDUDE) -C "$(AVRDUDE_DIR)/etc/avrdude.conf" -p $(MCU) -c arduino -P $(PORT) -b 115200 -D -U flash:w:firmware.hex:i

clean:
	rm -f firmware.elf firmware.hex

.PHONY: all size flash clean
