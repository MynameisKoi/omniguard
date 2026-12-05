import sys
import types
from pathlib import Path
from unittest.mock import patch

DEMO_DIR = Path(__file__).resolve().parent.parent / "demo"
if str(DEMO_DIR) not in sys.path:
    sys.path.insert(0, str(DEMO_DIR))

import pi_ot_controller as ot  # noqa: E402


class _FakeSMBus:
    def __init__(self, bus_num: int):
        self.bus_num = bus_num
        self.quick_calls = []
        self.writes = []
        self.closed = False

    def write_quick(self, addr: int) -> None:
        self.quick_calls.append(addr)
        if addr != 0x27:
            raise OSError("no device")

    def write_byte(self, addr: int, val: int) -> None:
        self.writes.append((addr, val))

    def close(self) -> None:
        self.closed = True


def _decode_lcd_stream(writes: list[tuple[int, int]]) -> list[tuple[int, str]]:
    """Decode 4-bit HD44780 nibble writes with RS/EN pulses into (mode, byte)."""
    events: list[tuple[int, int]] = []
    nibbles: list[tuple[int, int]] = []
    prev_en = False
    for _addr, val in writes:
        en = bool(val & ot.I2CLCD1602.ENABLE)
        if en and not prev_en:
            mode = val & ot.I2CLCD1602.LCD_CHR
            nibbles.append((mode, val & 0xF0))
            if len(nibbles) == 2:
                m1, hi = nibbles[0]
                m2, lo = nibbles[1]
                nibbles.clear()
                events.append((m1 or m2, hi | (lo >> 4)))
        prev_en = en
    return events


def test_format_lcd_lines_20x4_and_16x2():
    for state in ("normal", "compromised", "isolated", "cured"):
        lines_4 = ot.format_lcd_lines(state, "41.2C", rows=4)
        assert len(lines_4) == 4
        assert all(isinstance(line, str) and len(line) <= 20 for line in lines_4)

        lines_2 = ot.format_lcd_lines(state, "41.2C", rows=2)
        assert len(lines_2) == 2
        assert all(isinstance(line, str) and len(line) <= 16 for line in lines_2)

    assert ot.format_lcd_lines("normal", "41.2C", rows=4)[0] == "OMNIGUARD OT MONITOR"
    assert ot.format_lcd_lines("compromised", "41.2C", rows=4, glitch="CUSTOM GLITCH")[3] == "CUSTOM GLITCH"


def test_i2c_lcd_display_20x4_and_16x2_ddram_addresses():
    fake_mod = types.SimpleNamespace(SMBus=_FakeSMBus)
    with patch.dict(sys.modules, {"smbus2": fake_mod}), patch.object(ot.time, "sleep", return_value=None):
        lcd20 = ot.I2CLCD(bus_num=1, cols=20, rows=4)
        assert lcd20.available
        assert lcd20.addr == 0x27
        lcd20.bus.writes.clear()

        lcd20.display("LINE ONE", "LINE TWO", "LINE THREE", "LINE FOUR")
        events = _decode_lcd_stream(lcd20.bus.writes)
        cmd_addrs = [val for mode, val in events if mode == ot.I2CLCD1602.LCD_CMD]
        chars = "".join(chr(val) for mode, val in events if mode == ot.I2CLCD1602.LCD_CHR)
        assert cmd_addrs == [0x80, 0xC0, 0x94, 0xD4]
        assert len(chars) == 80
        assert chars[0:20] == "LINE ONE".ljust(20)
        assert chars[20:40] == "LINE TWO".ljust(20)
        assert chars[40:60] == "LINE THREE".ljust(20)
        assert chars[60:80] == "LINE FOUR".ljust(20)

        lcd16 = ot.I2CLCD1602(bus_num=1, cols=16, rows=2)
        lcd16.bus.writes.clear()
        lcd16.display("SYS: NORMAL", "FAN:ON  T:40.0C")
        events_16 = _decode_lcd_stream(lcd16.bus.writes)
        cmd_addrs_16 = [val for mode, val in events_16 if mode == ot.I2CLCD1602.LCD_CMD]
        chars_16 = "".join(chr(val) for mode, val in events_16 if mode == ot.I2CLCD1602.LCD_CHR)
        assert cmd_addrs_16 == [0x80, 0xC0]
        assert len(chars_16) == 32
        assert chars_16[0:16] == "SYS: NORMAL".ljust(16)
        assert chars_16[16:32] == "FAN:ON  T:40.0C".ljust(16)


def test_simulate_test_cycle_both_geometries(capsys):
    clock = {"t": 1000.0}

    def fake_time():
        clock["t"] += 1.0
        return clock["t"]

    with (
        patch.object(ot.time, "sleep", return_value=None),
        patch.object(ot.time, "time", side_effect=fake_time),
        patch.object(ot, "read_temperature_c", return_value=42.5),
    ):
        hw4 = ot.OTHardware(simulate=True, lcd_cols=20, lcd_rows=4)
        ot.run_test_cycle(hw4)
        out4 = capsys.readouterr().out
        assert "OMNIGUARD OT MONITOR" in out4
        assert "HOST: [ ISOLATED ]" in out4
        assert "Hardware cycle complete." in out4

        hw2 = ot.OTHardware(simulate=True, lcd_cols=16, lcd_rows=2)
        ot.run_test_cycle(hw2)
        out2 = capsys.readouterr().out
        assert "SYS: NORMAL" in out2
        assert "HOST ISOLATED" in out2


def test_i2c_lcd_recovers_from_transient_oserror():
    class _GlitchySMBus(_FakeSMBus):
        def __init__(self, bus_num: int):
            super().__init__(bus_num)
            self.fail_next_write = False

        def write_byte(self, addr: int, val: int) -> None:
            if self.fail_next_write:
                self.fail_next_write = False
                raise OSError(121, "Remote I/O error")
            super().write_byte(addr, val)

    fake_mod = types.SimpleNamespace(SMBus=_GlitchySMBus)
    with patch.dict(sys.modules, {"smbus2": fake_mod}), patch.object(ot.time, "sleep", return_value=None):
        lcd = ot.I2CLCD(bus_num=1, cols=20, rows=4)
        assert lcd.available
        lcd.bus.writes.clear()
        lcd.bus.fail_next_write = True

        lcd.display("A", "B", "C", "D")
        events = _decode_lcd_stream(lcd.bus.writes)
        cmd_addrs = [val for mode, val in events if mode == ot.I2CLCD1602.LCD_CMD]
        assert cmd_addrs[-4:] == [0x80, 0xC0, 0x94, 0xD4]
        chars = "".join(chr(val) for mode, val in events if mode == ot.I2CLCD1602.LCD_CHR)
        assert chars.endswith(
            "A".ljust(20) + "B".ljust(20) + "C".ljust(20) + "D".ljust(20)
        )


def test_i2c_lcd_resync_and_fan_toggle_resyncs_lcd():
    fake_mod = types.SimpleNamespace(SMBus=_FakeSMBus)
    with patch.dict(sys.modules, {"smbus2": fake_mod}), patch.object(ot.time, "sleep", return_value=None):
        lcd = ot.I2CLCD(bus_num=1, cols=20, rows=4)
        assert lcd.available
        lcd.bus.writes.clear()

        lcd.resync()
        events = _decode_lcd_stream(lcd.bus.writes)
        cmds = [val for mode, val in events if mode == ot.I2CLCD1602.LCD_CMD]
        assert cmds == [0x33, 0x32, 0x28, 0x0C, 0x06]

        class _DummyPin:
            def on(self):
                pass

            def off(self):
                pass

        resync_calls = []
        hw = ot.OTHardware(simulate=True, lcd_cols=20, lcd_rows=4)
        hw.fan_in1 = _DummyPin()
        hw.fan_en = _DummyPin()
        hw.lcd = lcd
        with patch.object(lcd, "resync", side_effect=lambda: resync_calls.append(True)):
            hw.set_fan(True)
            hw.set_fan(True)
            hw.set_fan(False)
            hw.set_fan(False)
        assert len(resync_calls) == 2


def test_run_test_cycle_loop_mode(capsys):
    clock = {"t": 2000.0}

    def fake_time():
        clock["t"] += 1.0
        return clock["t"]

    with (
        patch.object(ot.time, "sleep", return_value=None),
        patch.object(ot.time, "time", side_effect=fake_time),
        patch.object(ot, "read_temperature_c", return_value=41.0),
    ):
        hw4 = ot.OTHardware(simulate=True, lcd_cols=20, lcd_rows=4)
        ot.run_test_cycle(hw4, loop=True, max_cycles=2)
        out = capsys.readouterr().out
        assert "[TEST] Cycle #1" in out
        assert "[TEST] Cycle #2" in out
        assert "Hardware cycle complete." in out
