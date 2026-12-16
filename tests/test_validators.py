from app.detectors.validators import is_valid_pan, luhn_checksum, verhoeff_checksum


class TestVerhoeffChecksum:
    def test_valid_plain(self):
        assert verhoeff_checksum("234567890124") is True

    def test_valid_spaced(self):
        assert verhoeff_checksum("3456 7890 1238") is True

    def test_valid_dashed(self):
        assert verhoeff_checksum("4567-8901-2341") is True

    def test_valid_dotted(self):
        assert verhoeff_checksum("3456.7890.1238") is True

    def test_invalid_checksum(self):
        assert verhoeff_checksum("234567890120") is False

    def test_wrong_length(self):
        assert verhoeff_checksum("23456789012") is False

    def test_non_digit(self):
        assert verhoeff_checksum("23456789012A") is False


class TestLuhnChecksum:
    def test_valid_plain(self):
        assert luhn_checksum("4000001234567899") is True

    def test_valid_spaced(self):
        assert luhn_checksum("5100 0012 3456 7895") is True

    def test_valid_dashed(self):
        assert luhn_checksum("3400-0012-3456-7897") is True

    def test_valid_dotted(self):
        assert luhn_checksum("3400.0012.3456.7897") is True

    def test_invalid_checksum(self):
        assert luhn_checksum("4000001234567890") is False

    def test_too_short(self):
        assert luhn_checksum("4000001") is False

    def test_non_digit(self):
        assert luhn_checksum("400000123456789X") is False


class TestPanFormat:
    def test_valid_pan(self):
        assert is_valid_pan("ABCDE1234F") is True

    def test_valid_pan_other(self):
        assert is_valid_pan("PQRSX5678L") is True

    def test_missing_trailing_letter(self):
        assert is_valid_pan("ABCDE12345") is False

    def test_lowercase_accepted(self):
        # Case-insensitive on purpose: a casually-typed lowercase PAN is still
        # a PAN and should still be caught, not silently waved through.
        assert is_valid_pan("abcde1234f") is True

    def test_wrong_digit_count(self):
        assert is_valid_pan("ABCDE123F") is False
