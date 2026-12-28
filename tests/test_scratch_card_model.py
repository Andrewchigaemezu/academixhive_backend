from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema
import unittest
from sqlalchemy import CheckConstraint, event
from app import create_app
from app.extensions import db
from app.models.scratch_card import ScratchCard, _validate_scratch_card_credentials


class TestScratchCardModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_sc_model")

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def tearDown(self):
        # Guarantee session clean after each test without leaving any dirty state
        db.session.rollback()

    # =========================================================================
    # 1. Plaintext PIN Attribute Validation Tests (@validates("pin"))
    # =========================================================================

    def test_valid_plaintext_pin_including_leading_zero(self):
        """Valid 12-digit numeric PINs, including leading zeros, must be accepted as strings."""
        valid_pins = [
            "012345678901",
            "000000000000",
            "001234567890",
            "999999999999",
            "123456789012",
        ]
        for p in valid_pins:
            card = ScratchCard(pin=p)
            self.assertEqual(card.pin, p)
            self.assertIsInstance(card.pin, str)
            self.assertEqual(len(card.pin), 12)

    def test_pin_attribute_allows_none_for_legacy_cards(self):
        """@validates('pin') must allow None for legacy cards."""
        card = ScratchCard(pin=None)
        self.assertIsNone(card.pin)

    def test_rejection_of_malformed_pins(self):
        """PIN validation must strictly reject booleans, non-strings, whitespace, incorrect lengths, and non-ASCII digits."""
        invalid_pins = [
            True,
            False,
            123456789012,
            12.34,
            [],
            {},
            "",
            " ",
            "            ",
            " 012345678901",
            "012345678901 ",
            "01234 5678901",
            "12345",
            "12345678901",     # 11 digits
            "1234567890123",   # 13 digits
            "01234567890a",
            "01234567890!",
            "01234567890\n",
            "01234567890\t",
            "১২৩৪৫৬৭৮৯০১২",    # Non-ASCII Unicode digits
        ]
        for bad_pin in invalid_pins:
            with self.subTest(bad_pin=bad_pin):
                with self.assertRaises(ValueError):
                    ScratchCard(pin=bad_pin)

    # =========================================================================
    # 2. Legacy Hash Attribute Validation Tests (@validates("pin_hash"))
    # =========================================================================

    def test_valid_legacy_hash_accepted(self):
        """Valid legacy hashes must be accepted, and None must be accepted for pin_hash."""
        valid_hashes = [
            None,
            "scrypt:32768:8:1$legacy_hash_example_1234567890",
            "pbkdf2:sha256:600000$salt$hash_value",
            "a" * 255,
        ]
        for h in valid_hashes:
            card = ScratchCard(pin_hash=h)
            self.assertEqual(card.pin_hash, h)

    def test_rejection_of_invalid_pin_hashes(self):
        """pin_hash must reject booleans, non-strings (other than None), empty/whitespace strings, and >255 chars."""
        invalid_hashes = [
            True,
            False,
            12345,
            "",
            "   ",
            "a" * 256,
        ]
        for bad_hash in invalid_hashes:
            with self.subTest(bad_hash=bad_hash):
                with self.assertRaises(ValueError):
                    ScratchCard(pin_hash=bad_hash)

    # =========================================================================
    # 3. Fingerprint Attribute Validation Tests (HMAC-SHA256 64-char Hex)
    # =========================================================================

    def test_acceptance_of_valid_64_character_hex_fingerprints(self):
        """Valid 64-character hexadecimal fingerprints must be accepted and normalized to lowercase."""
        valid_fps = [
            "a" * 64,
            "0" * 64,
            "5dbde784bcb81371e3e72c947137a2879e82a1de4a51c4a26e21dc6f1d431fea",
            "888A3630C4B91BF87B9D10E54C87E3A1459147FAFE8E8A0C32481F6F8039694C",  # Uppercase
            "0123456789abcdef" * 4,
        ]
        for fp in valid_fps:
            card = ScratchCard(pin_fingerprint=fp)
            self.assertEqual(card.pin_fingerprint, fp.lower())
            self.assertEqual(len(card.pin_fingerprint), 64)

    def test_rejection_of_malformed_fingerprints(self):
        """pin_fingerprint must reject None, booleans, non-strings, whitespace, length != 64, and non-hex characters."""
        invalid_fps = [
            None,
            True,
            False,
            12345,
            [],
            "",
            " " * 64,
            " " + ("a" * 63),
            ("a" * 63) + " ",
            "a" * 63,          # 63 chars (too short)
            "a" * 65,          # 65 chars (too long)
            "g" * 64,          # Non-hex character 'g'
            "z" * 64,          # Non-hex character 'z'
            "!" * 64,          # Non-hex character '!'
            ("a" * 63) + "g",
            ("a" * 63) + "!",
        ]
        for bad_fp in invalid_fps:
            with self.subTest(bad_fp=bad_fp):
                with self.assertRaises(ValueError):
                    ScratchCard(pin_fingerprint=bad_fp)

    # =========================================================================
    # 4. Multi-Attribute Credential Validation Tests (validate_credentials())
    # =========================================================================

    def test_valid_plaintext_only_credential(self):
        """A new record with valid 12-digit PIN and pin_hash=None must satisfy credentials validation."""
        card = ScratchCard(
            pin="001234567890",
            pin_hash=None,
            pin_fingerprint="c" * 64,
        )
        card.validate_credentials()
        self.assertEqual(card.pin, "001234567890")
        self.assertIsNone(card.pin_hash)

    def test_valid_plaintext_pin_with_optional_legacy_hash(self):
        """A record with valid 12-digit PIN and optional legacy hash must satisfy credentials validation."""
        card = ScratchCard(
            pin="012345678901",
            pin_hash="scrypt:32768:8:1$optional_hash",
            pin_fingerprint="b" * 64,
        )
        card.validate_credentials()
        self.assertEqual(card.pin, "012345678901")
        self.assertEqual(card.pin_hash, "scrypt:32768:8:1$optional_hash")

    def test_valid_legacy_hash_only_record(self):
        """A legacy record with pin=None and valid pin_hash must satisfy credentials validation."""
        card = ScratchCard(
            pin=None,
            pin_hash="scrypt:32768:8:1$legacy_hash_abc",
            pin_fingerprint="a" * 64,
        )
        card.validate_credentials()
        self.assertIsNone(card.pin)
        self.assertEqual(card.pin_hash, "scrypt:32768:8:1$legacy_hash_abc")

    def test_rejection_of_record_with_neither_credential(self):
        """A record with neither a valid plaintext PIN nor a legacy pin_hash must be rejected."""
        card = ScratchCard(
            pin=None,
            pin_hash=None,
            pin_fingerprint="d" * 64,
        )
        with self.assertRaises(ValueError) as ctx:
            card.validate_credentials()
        self.assertIn(
            "must have either a valid 12-digit plaintext PIN or a non-empty legacy pin_hash",
            str(ctx.exception),
        )

    def test_rejection_of_invalid_pin_when_hash_is_present(self):
        """A populated invalid PIN must be strictly rejected even when a valid legacy hash exists."""
        invalid_pin_values = [
            "123",              # Too short
            "1234567890123",    # Too long
            "01234567890a",     # Non-digit
            " 012345678901",    # Leading whitespace
            "012345678901 ",    # Trailing whitespace
            "01234 5678901",    # Internal whitespace
            True,               # Boolean True
            False,              # Boolean False
            123456789012,       # Integer
            "",                 # Empty string
        ]
        for bad_pin in invalid_pin_values:
            with self.subTest(bad_pin=bad_pin):
                card = ScratchCard(
                    pin_fingerprint="e" * 64,
                    pin_hash="scrypt:32768:8:1$valid_legacy_hash",
                )
                card.__dict__["pin"] = bad_pin
                with self.assertRaises(ValueError):
                    card.validate_credentials()

    def test_rejection_of_invalid_hash_when_pin_is_none(self):
        """When pin is None, pin_hash must be non-empty and valid."""
        invalid_hashes = [
            "",
            "   ",
            True,
            False,
            12345,
            "a" * 256,
        ]
        for bad_hash in invalid_hashes:
            with self.subTest(bad_hash=bad_hash):
                card = ScratchCard(pin=None, pin_fingerprint="a" * 64)
                card.__dict__["pin_hash"] = bad_hash
                with self.assertRaises(ValueError):
                    card.validate_credentials()

    def test_rejection_of_invalid_optional_hash_when_valid_pin_is_present(self):
        """When a valid PIN is present, if an optional hash is populated, it cannot be malformed or invalid."""
        invalid_hashes = [
            "",
            "   ",
            True,
            False,
            12345,
            "a" * 256,
        ]
        for bad_hash in invalid_hashes:
            with self.subTest(bad_hash=bad_hash):
                card = ScratchCard(pin="012345678901", pin_fingerprint="b" * 64)
                card.__dict__["pin_hash"] = bad_hash
                with self.assertRaises(ValueError):
                    card.validate_credentials()

    # =========================================================================
    # 5. ORM Event Listeners and Persistence Lifecycle Tests
    # =========================================================================

    def test_event_listeners_registration(self):
        """Verify that _validate_scratch_card_credentials is registered for before_insert and before_update."""
        self.assertTrue(
            event.contains(ScratchCard, "before_insert", _validate_scratch_card_credentials),
            "before_insert listener is not registered on ScratchCard",
        )
        self.assertTrue(
            event.contains(ScratchCard, "before_update", _validate_scratch_card_credentials),
            "before_update listener is not registered on ScratchCard",
        )

    def test_event_listener_direct_dispatch(self):
        """Directly invoking _validate_scratch_card_credentials validates credentials as expected."""
        # Valid plaintext card passes
        valid_card = ScratchCard(
            pin="012345678901",
            pin_hash=None,
            pin_fingerprint="1" * 64,
        )
        _validate_scratch_card_credentials(None, None, valid_card)

        # Valid legacy hash-only card passes
        valid_legacy = ScratchCard(
            pin=None,
            pin_hash="scrypt:32768:8:1$legacy_hash",
            pin_fingerprint="1" * 64,
        )
        _validate_scratch_card_credentials(None, None, valid_legacy)

        # Invalid card raises ValueError
        invalid_card = ScratchCard(
            pin=None,
            pin_hash=None,
            pin_fingerprint="2" * 64,
        )
        with self.assertRaises(ValueError):
            _validate_scratch_card_credentials(None, None, invalid_card)

    def test_orm_flush_triggers_credentials_validation_and_aborts_before_sql(self):
        """Session flush must trigger before_insert and abort with ValueError before executing SQL."""
        card_no_creds = ScratchCard(
            pin=None,
            pin_hash=None,
            pin_fingerprint="3" * 64,
            school_id=1,
            student_id=1,
            academic_session_id=1,
            academic_term_id=1,
            created_by=1,
        )
        db.session.add(card_no_creds)
        try:
            with self.assertRaises(ValueError) as ctx:
                db.session.flush()
            self.assertIn(
                "must have either a valid 12-digit plaintext PIN or a non-empty legacy pin_hash",
                str(ctx.exception),
            )
        finally:
            db.session.rollback()

        # Also verify invalid PIN with hash present aborts on flush
        card_invalid_pin_with_hash = ScratchCard(
            pin_fingerprint="4" * 64,
            pin_hash="scrypt:32768:8:1$dummy_hash",
            school_id=1,
            student_id=1,
            academic_session_id=1,
            academic_term_id=1,
            created_by=1,
        )
        card_invalid_pin_with_hash.__dict__["pin"] = "invalid_pin_val"
        db.session.add(card_invalid_pin_with_hash)
        try:
            with self.assertRaises(ValueError) as ctx:
                db.session.flush()
            self.assertIn("pin must be exactly 12 numeric digits", str(ctx.exception))
        finally:
            db.session.rollback()

    # =========================================================================
    # 6. Table Check Constraints Inspection
    # =========================================================================

    def test_table_check_constraints_definitions(self):
        """Table check constraints for pin format and presence must match the approved specification."""
        check_constraints = {
            c.name: c for c in ScratchCard.__table__.constraints if isinstance(c, CheckConstraint)
        }
        self.assertIn("ck_scratch_cards_pin_presence", check_constraints)
        self.assertIn("ck_scratch_cards_pin_format", check_constraints)

        presence_sql = str(check_constraints["ck_scratch_cards_pin_presence"].sqltext)
        format_sql = str(check_constraints["ck_scratch_cards_pin_format"].sqltext)

        expected_presence = (
            "(pin IS NOT NULL AND length(pin) = 12 AND pin ~ '^[0-9]{12}$') OR "
            "(pin IS NULL AND pin_hash IS NOT NULL AND length(trim(pin_hash)) > 0)"
        )
        expected_format = "pin IS NULL OR (length(pin) = 12 AND pin ~ '^[0-9]{12}$')"

        self.assertEqual(presence_sql, expected_presence)
        self.assertEqual(format_sql, expected_format)


if __name__ == "__main__":
    unittest.main()
