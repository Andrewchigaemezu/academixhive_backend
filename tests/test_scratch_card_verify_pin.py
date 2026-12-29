import unittest

from app import create_app
from app.services.result.scratch_card_service import ScratchCardService


class TestScratchCardVerifyPin(unittest.TestCase):
    """
    Focused unit tests for ScratchCardService.verify_pin().
    Validates plaintext PIN verification, leading zero preservation, strict 12 ASCII
    digits enforcement, and strict no-normalization policy.
    """

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app_context = cls.app.app_context()
        cls.app_context.push()

    @classmethod
    def tearDownClass(cls):
        cls.app_context.pop()

    # =========================================================================
    # 1. Plaintext PIN Verification: Correct Matches & Leading Zeros
    # =========================================================================

    def test_plaintext_pin_correct_match(self):
        """Valid 12-digit ASCII PIN matches identical stored_pin."""
        pin = "123456789012"
        self.assertTrue(
            ScratchCardService.verify_pin(
                pin=pin,
                stored_pin=pin,
            )
        )

    def test_plaintext_pin_leading_zeros_accepted_and_matched(self):
        """PINs with single or multiple leading zeros are accepted and strictly matched."""
        leading_zero_pins = [
            "012345678901",
            "000000000000",
            "001234567890",
            "000012345678",
            "099999999999",
        ]
        for p in leading_zero_pins:
            with self.subTest(pin=p):
                self.assertTrue(
                    ScratchCardService.verify_pin(
                        pin=p,
                        stored_pin=p,
                    )
                )

    def test_plaintext_pin_mismatch_returns_false(self):
        """Mismatch between submitted pin and stored_pin returns False."""
        pin = "012345678901"
        mismatched_pins = [
            "012345678902",  # Last digit differs
            "112345678901",  # First digit differs
            "012349978901",  # Middle digits differ
            "999999999999",
            "000000000000",
        ]
        for bad_p in mismatched_pins:
            with self.subTest(bad_p=bad_p):
                self.assertFalse(
                    ScratchCardService.verify_pin(
                        pin=pin,
                        stored_pin=bad_p,
                    )
                )

    # =========================================================================
    # 2. Strict No-Normalization & Whitespace Rejection
    # =========================================================================

    def test_rejection_of_whitespace_in_submitted_pin(self):
        """Submitted PIN with leading, trailing, or internal whitespace is NOT normalized and returns False."""
        valid_pin = "012345678901"
        whitespace_pins = [
            " 012345678901",   # Leading space
            "012345678901 ",   # Trailing space
            " 012345678901 ",  # Both
            "01234 5678901",   # Internal space
            "\t012345678901",  # Tab
            "012345678901\n",  # Newline
            "            ",    # 12 spaces
            "",                # Empty string
        ]
        for wp in whitespace_pins:
            with self.subTest(whitespace_pin=repr(wp)):
                self.assertFalse(
                    ScratchCardService.verify_pin(
                        pin=wp,
                        stored_pin=valid_pin,
                    )
                )

    def test_rejection_of_whitespace_in_stored_pin(self):
        """If stored_pin contains whitespace, verification fails without fallback."""
        valid_pin = "012345678901"
        invalid_stored_pins = [
            " 012345678901",
            "012345678901 ",
            "01234 5678901",
            "            ",
        ]
        for sp in invalid_stored_pins:
            with self.subTest(stored_pin=repr(sp)):
                self.assertFalse(
                    ScratchCardService.verify_pin(
                        pin=valid_pin,
                        stored_pin=sp,
                    )
                )

    # =========================================================================
    # 3. Wrong Lengths & Non-ASCII Digits
    # =========================================================================

    def test_rejection_of_wrong_length_pins(self):
        """PINs with length != 12 digits are rejected."""
        valid_pin = "012345678901"
        wrong_length_pins = [
            "0",
            "123",
            "12345678901",    # 11 digits (too short)
            "1234567890123",  # 13 digits (too long)
            "1234567890123456",
        ]
        for wlp in wrong_length_pins:
            with self.subTest(wrong_length=wlp):
                self.assertFalse(
                    ScratchCardService.verify_pin(
                        pin=wlp,
                        stored_pin=valid_pin,
                    )
                )

    def test_rejection_of_non_ascii_digits(self):
        """PINs containing non-ASCII Unicode digits or alphabetic characters are rejected."""
        valid_pin = "012345678901"
        non_ascii_pins = [
            "১২৩৪৫৬৭৮৯০১২",    # Bengali digits
            "١٢٣٤٥٦٧٨٩٠١٢",    # Arabic-Indic digits
            "१२३४५६७८९०१२",    # Devanagari digits
            "01234567890a",    # Hex / alphanumeric
            "01234567890A",
            "01234567890!",    # Special character
            "abcdefghijkl",
        ]
        for nap in non_ascii_pins:
            with self.subTest(non_ascii_pin=nap):
                self.assertFalse(
                    ScratchCardService.verify_pin(
                        pin=nap,
                        stored_pin=valid_pin,
                    )
                )

    # =========================================================================
    # 4. Malformed Input & Non-String Types
    # =========================================================================

    def test_rejection_of_non_string_and_boolean_types(self):
        """Non-string types (booleans, integers, floats, None, objects) return False."""
        valid_pin = "012345678901"
        bad_types = [
            True,
            False,
            123456789012,
            12.34,
            None,
            [],
            {},
        ]
        for bt in bad_types:
            with self.subTest(bad_type=type(bt)):
                self.assertFalse(
                    ScratchCardService.verify_pin(
                        pin=bt,
                        stored_pin=valid_pin,
                    )
                )
                self.assertFalse(
                    ScratchCardService.verify_pin(
                        pin=valid_pin,
                        stored_pin=bt,
                    )
                )

    # =========================================================================
    # 5. Missing or Malformed Stored PIN Returns False
    # =========================================================================

    def test_rejection_of_malformed_or_missing_stored_pin(self):
        """When stored_pin is missing or malformed, verify_pin strictly returns False."""
        submitted_pin = "012345678901"
        malformed_stored_pins = [
            None,
            "bad_pin",
            "123",
            "12345678901",    # 11 digits
            "1234567890123",  # 13 digits
            True,
            False,
            123456789012,
            "01234567890a",
        ]
        for msp in malformed_stored_pins:
            with self.subTest(malformed_stored_pin=repr(msp)):
                self.assertFalse(
                    ScratchCardService.verify_pin(
                        pin=submitted_pin,
                        stored_pin=msp,
                    )
                )


if __name__ == "__main__":
    unittest.main()
