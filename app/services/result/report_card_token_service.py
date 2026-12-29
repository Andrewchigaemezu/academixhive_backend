import math
from datetime import timedelta
from typing import Any, Dict, Optional
from flask import current_app
from flask_jwt_extended import create_access_token, decode_token
from flask_jwt_extended.exceptions import JWTExtendedException
from jwt.exceptions import PyJWTError


class ReportCardTokenService:
    """
    Dedicated domain service for issuing and verifying short-lived, cryptographically
    signed tokens for public student report card PDF downloads.

    Uses Flask-JWT-Extended infrastructure with explicit purpose claim enforcement,
    guaranteeing complete isolation from standard user authentication tokens.
    """

    TOKEN_TYPE = "report_card_download"
    DEFAULT_EXPIRY = timedelta(minutes=15)

    REQUIRED_IDENTIFIERS = (
        "school_id",
        "student_id",
        "school_class_id",
        "academic_session_id",
        "academic_term_id",
        "student_term_result_id",
        "scratch_card_id",
    )

    # =========================================================================
    # Validation Helpers
    # =========================================================================

    @staticmethod
    def _validate_positive_integer(val: Any, field_name: str) -> int:
        """
        Validates that a value is a strict positive integer.
        Rejects None, booleans, floats, strings, non-integers, and values <= 0.
        """
        if val is None:
            raise ValueError(f"{field_name} is required and cannot be null.")
        if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
            raise ValueError(f"{field_name} must be a positive integer.")
        return val

    @classmethod
    def _resolve_expiry(cls, expires_delta: Optional[timedelta] = None) -> timedelta:
        """
        Resolves and validates the token expiration duration.
        Prioritizes explicit expires_delta argument, then Flask configuration,
        and finally the service's DEFAULT_EXPIRY.
        """
        if expires_delta is not None:
            if (
                isinstance(expires_delta, bool)
                or not isinstance(expires_delta, timedelta)
                or expires_delta.total_seconds() <= 0
            ):
                raise ValueError("expires_delta must be a positive timedelta.")
            return expires_delta

        try:
            if current_app and "REPORT_CARD_DOWNLOAD_TOKEN_EXPIRES" in current_app.config:
                cfg_expiry = current_app.config["REPORT_CARD_DOWNLOAD_TOKEN_EXPIRES"]
                if (
                    cfg_expiry is None
                    or isinstance(cfg_expiry, bool)
                    or not isinstance(cfg_expiry, timedelta)
                    or cfg_expiry.total_seconds() <= 0
                ):
                    raise ValueError(
                        "Configured REPORT_CARD_DOWNLOAD_TOKEN_EXPIRES must be a positive timedelta."
                    )
                return cfg_expiry
        except RuntimeError:
            # Invoked outside an active Flask application context
            pass

        return cls.DEFAULT_EXPIRY

    # =========================================================================
    # Token Issuance
    # =========================================================================

    @classmethod
    def create_download_token(
        cls,
        school_id: int,
        student_id: int,
        school_class_id: int,
        academic_session_id: int,
        academic_term_id: int,
        student_term_result_id: int,
        scratch_card_id: int,
        expires_delta: Optional[timedelta] = None,
    ) -> str:
        """
        Creates a short-lived, cryptographically signed report-card download token.

        Parameters:
            school_id: Database ID of the school.
            student_id: Database ID of the student.
            school_class_id: Immutable school class ID bound to the scratch card/result.
            academic_session_id: Database ID of the academic session.
            academic_term_id: Database ID of the academic term.
            student_term_result_id: Database ID of the student's term result.
            scratch_card_id: Database ID of the active scratch card.
            expires_delta: Optional custom expiration timedelta.

        Returns:
            str: Encoded JWT string carrying dedicated download claims.

        Raises:
            ValueError: If any identifier is missing, boolean, non-integer, <= 0,
                        or if the expiration duration is invalid.
        """
        validated_school_id = cls._validate_positive_integer(school_id, "school_id")
        validated_student_id = cls._validate_positive_integer(student_id, "student_id")
        validated_class_id = cls._validate_positive_integer(
            school_class_id, "school_class_id"
        )
        validated_session_id = cls._validate_positive_integer(
            academic_session_id, "academic_session_id"
        )
        validated_term_id = cls._validate_positive_integer(
            academic_term_id, "academic_term_id"
        )
        validated_term_result_id = cls._validate_positive_integer(
            student_term_result_id, "student_term_result_id"
        )
        validated_card_id = cls._validate_positive_integer(
            scratch_card_id, "scratch_card_id"
        )

        expiry = cls._resolve_expiry(expires_delta)

        claims: Dict[str, Any] = {
            "token_type": cls.TOKEN_TYPE,
            "school_id": validated_school_id,
            "student_id": validated_student_id,
            "school_class_id": validated_class_id,
            "academic_session_id": validated_session_id,
            "academic_term_id": validated_term_id,
            "student_term_result_id": validated_term_result_id,
            "scratch_card_id": validated_card_id,
        }

        identity = f"{cls.TOKEN_TYPE}:{validated_card_id}:{validated_term_result_id}"

        return create_access_token(
            identity=identity,
            additional_claims=claims,
            expires_delta=expiry,
        )

    # =========================================================================
    # Token Verification
    # =========================================================================

    @classmethod
    def verify_download_token(cls, token: str) -> Dict[str, Any]:
        """
        Verifies a report-card download token and extracts its validated claims.

        Parameters:
            token: Encoded JWT string to verify.

        Returns:
            Dict[str, Any]: Verified token payload containing:
                - token_type: str ("report_card_download")
                - school_id: int
                - student_id: int
                - school_class_id: int
                - academic_session_id: int
                - academic_term_id: int
                - student_term_result_id: int
                - scratch_card_id: int
                - identity: str
                - sub: str
                - jti: str
                - exp: Union[int, float]
                - iat: Union[int, float]

        Raises:
            ValueError: If the token is empty, malformed, expired, incorrectly signed,
                        or contains missing/invalid claims, mismatched sub, or wrong purpose.
        """
        if (
            token is None
            or isinstance(token, bool)
            or not isinstance(token, str)
            or not token.strip()
        ):
            raise ValueError("Download token is required and must be a non-empty string.")

        cleaned_token = token.strip()

        try:
            decoded = decode_token(cleaned_token)
        except (JWTExtendedException, PyJWTError) as e:
            raise ValueError("Invalid or expired download token.") from e

        if not isinstance(decoded, dict):
            raise ValueError("Invalid token payload structure.")

        # 1. Enforce dedicated purpose claim
        if decoded.get("token_type") != cls.TOKEN_TYPE:
            raise ValueError("Token purpose is invalid for report card download.")

        # 2. Validate all required domain identifiers
        validated_payload: Dict[str, Any] = {
            "token_type": cls.TOKEN_TYPE,
        }
        for field in cls.REQUIRED_IDENTIFIERS:
            val = decoded.get(field)
            validated_payload[field] = cls._validate_positive_integer(val, field)

        # 3. Validate standard JWT claims
        jti = decoded.get("jti")
        if (
            jti is None
            or isinstance(jti, bool)
            or not isinstance(jti, str)
            or not jti.strip()
        ):
            raise ValueError("Token contains invalid or missing 'jti' claim.")
        validated_payload["jti"] = jti.strip()

        exp = decoded.get("exp")
        if (
            exp is None
            or isinstance(exp, bool)
            or not isinstance(exp, (int, float))
            or not math.isfinite(exp)
            or exp <= 0
        ):
            raise ValueError("Token contains invalid or missing 'exp' claim.")
        validated_payload["exp"] = exp

        iat = decoded.get("iat")
        if (
            iat is None
            or isinstance(iat, bool)
            or not isinstance(iat, (int, float))
            or not math.isfinite(iat)
            or iat <= 0
        ):
            raise ValueError("Token contains invalid or missing 'iat' claim.")
        validated_payload["iat"] = iat

        # 4. Enforce exact identity/sub format match against validated domain claims
        expected_sub = (
            f"{cls.TOKEN_TYPE}:{validated_payload['scratch_card_id']}:"
            f"{validated_payload['student_term_result_id']}"
        )
        sub = decoded.get("sub")
        if (
            sub is None
            or isinstance(sub, bool)
            or not isinstance(sub, str)
            or sub.strip() != expected_sub
        ):
            raise ValueError("Token contains invalid or mismatched 'sub' identity claim.")
        validated_payload["identity"] = sub.strip()
        validated_payload["sub"] = sub.strip()

        return validated_payload
