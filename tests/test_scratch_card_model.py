from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema
import unittest
from datetime import datetime, timedelta, timezone
from sqlalchemy import CheckConstraint, Index, event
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

    def test_pin_attribute_rejects_none_and_malformed_values(self):
        """PIN validation must strictly reject None, booleans, non-strings, whitespace, wrong length, and non-ASCII digits."""
        invalid_pins = [
            None,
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
    # 2. pin_hash Removal Confirmation & Fingerprint Validation Tests
    # =========================================================================

    def test_pin_hash_completely_removed_from_model_and_schema(self):
        """ScratchCard ORM model and table schema must not define pin_hash."""
        self.assertFalse(hasattr(ScratchCard, "pin_hash"))
        self.assertNotIn("pin_hash", ScratchCard.__table__.columns)
        self.assertFalse(ScratchCard.__table__.columns["pin"].nullable)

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
    # 3. Multi-Attribute Credential Validation Tests (validate_credentials())
    # =========================================================================

    def test_valid_plaintext_and_fingerprint_credential(self):
        """A card with a valid 12-digit ASCII PIN and 64-char hex fingerprint passes validation."""
        card = ScratchCard(
            pin="001234567890",
            pin_fingerprint="C" * 64,
        )
        card.validate_credentials()
        self.assertEqual(card.pin, "001234567890")
        self.assertEqual(card.pin_fingerprint, "c" * 64)

    def test_rejection_of_missing_or_invalid_pin_in_validate_credentials(self):
        """Missing, None, or malformed PIN values must be rejected by validate_credentials()."""
        card_missing_pin = ScratchCard(pin_fingerprint="d" * 64)
        with self.assertRaises(ValueError) as ctx:
            card_missing_pin.validate_credentials()
        self.assertIn("valid 12-digit numeric plaintext PIN", str(ctx.exception))

        invalid_pin_values = [
            None,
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
                card = ScratchCard(pin_fingerprint="e" * 64)
                card.__dict__["pin"] = bad_pin
                with self.assertRaises(ValueError):
                    card.validate_credentials()

    def test_rejection_of_missing_or_invalid_fingerprint_in_validate_credentials(self):
        """Missing, None, or malformed pin_fingerprint values must be rejected by validate_credentials()."""
        card_missing_fp = ScratchCard(pin="012345678901")
        with self.assertRaises(ValueError):
            card_missing_fp.validate_credentials()

        for bad_fp in (None, "", "a" * 63, "g" * 64, True, 12345):
            with self.subTest(bad_fp=bad_fp):
                card = ScratchCard(pin="012345678901")
                card.__dict__["pin_fingerprint"] = bad_fp
                with self.assertRaises(ValueError):
                    card.validate_credentials()

    # =========================================================================
    # 4. ORM Event Listeners and Persistence Lifecycle Tests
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
        """Directly invoking _validate_scratch_card_credentials validates PIN and fingerprint."""
        valid_card = ScratchCard(
            pin="012345678901",
            pin_fingerprint="1" * 64,
        )
        _validate_scratch_card_credentials(None, None, valid_card)

        missing_pin_card = ScratchCard(pin_fingerprint="2" * 64)
        with self.assertRaises(ValueError):
            _validate_scratch_card_credentials(None, None, missing_pin_card)

        missing_fp_card = ScratchCard(pin="012345678901")
        with self.assertRaises(ValueError):
            _validate_scratch_card_credentials(None, None, missing_fp_card)

    def test_orm_flush_triggers_credentials_validation_and_aborts_before_sql(self):
        """Session flush must trigger before_insert and abort with ValueError before executing SQL."""
        card_no_pin = ScratchCard(
            pin_fingerprint="3" * 64,
            school_id=1,
            student_id=1,
            school_class_id=1,
            academic_session_id=1,
            academic_term_id=1,
            created_by=1,
        )
        db.session.add(card_no_pin)
        try:
            with self.assertRaises(ValueError) as ctx:
                db.session.flush()
            self.assertIn("valid 12-digit numeric plaintext PIN", str(ctx.exception))
        finally:
            db.session.rollback()

        card_invalid_pin = ScratchCard(
            pin_fingerprint="4" * 64,
            school_id=1,
            student_id=1,
            school_class_id=1,
            academic_session_id=1,
            academic_term_id=1,
            created_by=1,
        )
        card_invalid_pin.__dict__["pin"] = "invalid_pin_val"
        db.session.add(card_invalid_pin)
        try:
            with self.assertRaises(ValueError) as ctx:
                db.session.flush()
            self.assertIn("pin must be exactly 12 numeric digits", str(ctx.exception))
        finally:
            db.session.rollback()

    # =========================================================================
    # 6. Reusable Lifecycle, Usage Telemetry, Scope & Constraint Definitions
    # =========================================================================

    def test_lifecycle_statuses_and_record_use_telemetry(self):
        """Only ACTIVE and REVOKED statuses exist; record_use keeps ACTIVE and tracks usage safely."""
        self.assertEqual(ScratchCard.VALID_STATUSES, {"ACTIVE", "REVOKED"})
        self.assertFalse(hasattr(ScratchCard, "STATUS_USED"))
        self.assertFalse(hasattr(ScratchCard, "used_at"))
        self.assertFalse(hasattr(ScratchCard, "mark_used"))

        t0 = datetime(2026, 10, 1, 8, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(minutes=10)
        t2 = t0 + timedelta(minutes=30)

        card = ScratchCard(
            school_id=1,
            student_id=1,
            school_class_id=1,
            academic_session_id=1,
            academic_term_id=1,
            pin="012345678901",
            pin_fingerprint="a" * 64,
            status=ScratchCard.STATUS_ACTIVE,
            created_by=1,
            created_at=t0,
            usage_count=0,
        )
        card.record_use(t1)
        self.assertEqual(card.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(card.usage_count, 1)
        self.assertEqual(card.first_used_at, t1)
        self.assertEqual(card.last_used_at, t1)

        card.record_use(t2)
        self.assertEqual(card.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(card.usage_count, 2)
        self.assertEqual(card.first_used_at, t1)
        self.assertEqual(card.last_used_at, t2)

        card.revoke(t2 + timedelta(minutes=5))
        self.assertEqual(card.status, ScratchCard.STATUS_REVOKED)
        self.assertEqual(card.usage_count, 2)
        with self.assertRaises(ValueError):
            card.record_use(t2 + timedelta(minutes=10))

    def test_record_use_rejects_inconsistent_positive_usage_without_resetting(self):
        """record_use must reject positive usage_count with missing timestamps instead of resetting to 1."""
        t0 = datetime(2026, 10, 1, 8, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(minutes=10)

        # Positive usage_count with missing first_used_at
        card_missing_first = ScratchCard(
            pin="012345678901",
            pin_fingerprint="a" * 64,
            status=ScratchCard.STATUS_ACTIVE,
            created_at=t0,
            usage_count=3,
            first_used_at=None,
            last_used_at=t1,
        )
        with self.assertRaises(ValueError):
            card_missing_first.record_use(t1 + timedelta(minutes=5))
        self.assertEqual(card_missing_first.usage_count, 3)

        # Positive usage_count with missing last_used_at
        card_missing_last = ScratchCard(
            pin="012345678901",
            pin_fingerprint="b" * 64,
            status=ScratchCard.STATUS_ACTIVE,
            created_at=t0,
            usage_count=2,
            first_used_at=t1,
            last_used_at=None,
        )
        with self.assertRaises(ValueError):
            card_missing_last.record_use(t1 + timedelta(minutes=5))
        self.assertEqual(card_missing_last.usage_count, 2)

        # Zero usage_count with stray timestamps
        card_zero_with_ts = ScratchCard(
            pin="012345678901",
            pin_fingerprint="c" * 64,
            status=ScratchCard.STATUS_ACTIVE,
            created_at=t0,
            usage_count=0,
            first_used_at=t1,
            last_used_at=t1,
        )
        with self.assertRaises(ValueError):
            card_zero_with_ts.record_use(t1 + timedelta(minutes=5))
        self.assertEqual(card_zero_with_ts.usage_count, 0)

    def test_revoke_rejects_revoked_at_before_last_used_at_and_allows_ordinary_revoke(self):
        """revoke must prevent revoked_at < last_used_at while preserving ordinary revocation."""
        t0 = datetime(2026, 10, 1, 8, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(minutes=10)
        t2 = t0 + timedelta(minutes=20)

        card = ScratchCard(
            pin="012345678901",
            pin_fingerprint="d" * 64,
            status=ScratchCard.STATUS_ACTIVE,
            created_at=t0,
            usage_count=0,
        )
        card.record_use(t1)
        card.record_use(t2)

        with self.assertRaises(ValueError) as ctx:
            card.revoke(t2 - timedelta(seconds=1))
        self.assertIn("last_used_at", str(ctx.exception))
        self.assertEqual(card.status, ScratchCard.STATUS_ACTIVE)
        self.assertIsNone(card.revoked_at)

        # Ordinary revocation without explicit timestamp works
        card.revoke()
        self.assertEqual(card.status, ScratchCard.STATUS_REVOKED)
        self.assertIsNotNone(card.revoked_at)
        self.assertGreaterEqual(card.revoked_at, t2)

    def test_table_check_constraints_definitions(self):
        """Table check constraints and active partial unique index match the redesigned schema."""
        check_constraints = {
            c.name: c for c in ScratchCard.__table__.constraints if isinstance(c, CheckConstraint)
        }
        expected_names = {
            "ck_scratch_cards_status_valid",
            "ck_scratch_cards_status_lifecycle",
            "ck_scratch_cards_revoked_at_after_created",
            "ck_scratch_cards_revoked_at_after_last_used",
            "ck_scratch_cards_usage_count_non_negative",
            "ck_scratch_cards_usage_timestamps_consistency",
            "ck_scratch_cards_first_used_after_created",
            "ck_scratch_cards_last_used_after_first",
            "ck_scratch_cards_pin_format",
            "ck_scratch_cards_pin_fingerprint_format",
        }
        self.assertTrue(expected_names.issubset(set(check_constraints.keys())))
        self.assertNotIn("ck_scratch_cards_used_at_after_created", check_constraints)
        self.assertNotIn("ck_scratch_cards_pin_presence", check_constraints)

        format_sql = str(check_constraints["ck_scratch_cards_pin_format"].sqltext)
        revoked_last_used_sql = str(
            check_constraints["ck_scratch_cards_revoked_at_after_last_used"].sqltext
        )

        self.assertEqual(format_sql, "length(pin) = 12 AND pin ~ '^[0-9]{12}$'")
        self.assertEqual(
            revoked_last_used_sql,
            "revoked_at IS NULL OR last_used_at IS NULL OR revoked_at >= last_used_at",
        )

        indexes = {idx.name: idx for idx in ScratchCard.__table__.indexes if isinstance(idx, Index)}
        self.assertIn("uq_scratch_cards_active_student_scope", indexes)
        partial_idx = indexes["uq_scratch_cards_active_student_scope"]
        self.assertTrue(partial_idx.unique)
        self.assertEqual(
            [c.name for c in partial_idx.columns],
            ["school_id", "student_id", "academic_session_id", "academic_term_id"],
        )

    def test_validate_relationships_uses_loaded_fk_or_relationship_ids(self):
        """In-memory relationship check catches mismatches without issuing DB queries."""
        from types import SimpleNamespace

        card_bad = ScratchCard(
            school_id=10,
            academic_session_id=20,
            pin="012345678901",
            pin_fingerprint="a" * 64,
        )
        card_bad.__dict__["school_class"] = SimpleNamespace(school_id=11, academic_session_id=20)
        with self.assertRaises(ValueError):
            card_bad.validate_relationships()

        card_bad_session = ScratchCard(
            school_id=10,
            academic_session_id=20,
            pin="012345678901",
            pin_fingerprint="b" * 64,
        )
        card_bad_session.__dict__["school_class"] = SimpleNamespace(school_id=10, academic_session_id=21)
        with self.assertRaises(ValueError):
            card_bad_session.validate_relationships()


if __name__ == "__main__":
    unittest.main()
