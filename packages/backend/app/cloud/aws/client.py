import os
import re
import logging
from typing import Optional, Tuple, Dict, Any
import boto3
from botocore.config import Config
from botocore.exceptions import (
    ClientError,
    NoCredentialsError,
    PartialCredentialsError,
    EndpointConnectionError,
    ConnectTimeoutError,
    ReadTimeoutError,
    BotoCoreError,
)

logger = logging.getLogger(__name__)

# Standard adaptive retry configuration for resilient AWS API communication
AWS_CLIENT_CONFIG = Config(
    retries={
        "max_attempts": 5,
        "mode": "adaptive"
    },
    connect_timeout=10,
    read_timeout=30
)

ROLE_ARN_REGEX = re.compile(r"^arn:aws(?:-[a-z]+)?:iam::(\d{12}):role/[\w+=,.@/-]+$")


class AWSSessionError(Exception):
    """Sanitized, structured AWS authentication/STS error safe to surface to clients."""

    def __init__(self, code: str, message: str, http_status: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


def _map_aws_client_error(
    exc: ClientError,
    *,
    stage: str,
    base_caller_arn: Optional[str] = None,
    has_external_id: bool = False,
) -> AWSSessionError:
    err = exc.response.get("Error", {}) if hasattr(exc, "response") and isinstance(exc.response, dict) else {}
    error_code = str(err.get("Code", "") or "")
    error_msg = str(err.get("Message", "") or "").lower()

    if error_code == "InvalidClientTokenId":
        return AWSSessionError(
            code="INVALID_CLIENT_TOKEN_ID",
            message="Invalid AWS Access Key ID (InvalidClientTokenId). Verify the configured AWS credentials.",
            http_status=400,
        )
    if error_code == "SignatureDoesNotMatch":
        return AWSSessionError(
            code="SIGNATURE_DOES_NOT_MATCH",
            message="AWS signature verification failed (SignatureDoesNotMatch). Verify the AWS Secret Access Key.",
            http_status=400,
        )
    if error_code in ("ExpiredToken", "ExpiredTokenException"):
        return AWSSessionError(
            code="EXPIRED_TOKEN",
            message="AWS security token has expired (ExpiredToken). Refresh your AWS credentials.",
            http_status=400,
        )
    if error_code == "AccessDenied":
        if stage == "assume_role":
            if "externalid" in error_msg or "external id" in error_msg:
                return AWSSessionError(
                    code="EXTERNAL_ID_MISMATCH",
                    message="STS AssumeRole denied due to External ID mismatch. Ensure your IAM role trust policy sts:ExternalId condition matches the External ID shown in Aegivion.",
                    http_status=403,
                )
            principal_hint = f" (Aegivion caller ARN: {base_caller_arn})" if base_caller_arn else ""
            if "is not authorized to perform: sts:assumerole" in error_msg and "trust" not in error_msg:
                return AWSSessionError(
                    code="ASSUME_ROLE_ACCESS_DENIED",
                    message=f"STS AssumeRole denied{principal_hint}. Verify both the caller IAM user has sts:AssumeRole permission and the target role trust policy allows this principal.",
                    http_status=403,
                )
            ext_hint = " and sts:ExternalId condition" if has_external_id else ""
            return AWSSessionError(
                code="TRUST_POLICY_MISMATCH",
                message=f"Target role trust policy rejected STS AssumeRole{principal_hint}. Ensure the role trust policy trusts this principal{ext_hint}.",
                http_status=403,
            )
        return AWSSessionError(
            code="ACCESS_DENIED",
            message="AWS access denied. Verify IAM permissions for the configured credentials.",
            http_status=403,
        )
    if error_code in ("NoSuchEntity", "NoSuchEntityException"):
        return AWSSessionError(
            code="ROLE_NOT_FOUND",
            message="Target IAM Role ARN was not found in the AWS account.",
            http_status=404,
        )
    if error_code in ("MalformedPolicyDocument", "ValidationError", "InvalidParameterValue"):
        return AWSSessionError(
            code="INVALID_ROLE_ARN",
            message="Invalid IAM Role ARN or trust policy parameters.",
            http_status=400,
        )
    if error_code in ("OptInRequired", "InvalidRegion", "InvalidEndpoint"):
        return AWSSessionError(
            code="AWS_REGION_ERROR",
            message="AWS region is invalid or not enabled for this account.",
            http_status=400,
        )

    return AWSSessionError(
        code=error_code or "AWS_STS_ERROR",
        message="AWS STS verification failed. Please verify your IAM role and AWS configuration.",
        http_status=502,
    )


def get_base_aws_identity(region_name: Optional[str] = None) -> Dict[str, Any]:
    """
    Inspect the backend's configured base AWS identity via STS GetCallerIdentity.
    Returns sanitized identity metadata without raising or exposing secrets.
    """
    region = region_name or os.getenv("AWS_REGION", "ap-south-1")
    access_key = os.getenv("AWS_ACCESS_KEY_ID")
    secret_key = os.getenv("AWS_SECRET_ACCESS_KEY")

    try:
        if access_key and secret_key:
            session = boto3.Session(
                aws_access_key_id=access_key,
                aws_secret_access_key=secret_key,
                region_name=region,
            )
        else:
            session = boto3.Session(region_name=region)

        sts = session.client("sts", config=AWS_CLIENT_CONFIG)
        identity = sts.get_caller_identity()
        return {
            "configured": True,
            "account_id": identity.get("Account"),
            "arn": identity.get("Arn"),
        }
    except (NoCredentialsError, PartialCredentialsError):
        return {
            "configured": False,
            "error_code": "MISSING_AWS_CREDENTIALS",
            "error_message": "Backend AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY are not configured.",
        }
    except ClientError as exc:
        mapped = _map_aws_client_error(exc, stage="base_identity")
        return {
            "configured": False,
            "error_code": mapped.code,
            "error_message": mapped.message,
        }
    except Exception:
        return {
            "configured": False,
            "error_code": "AWS_NETWORK_ERROR",
            "error_message": "Unable to verify backend AWS caller identity.",
        }


def verify_and_create_aws_session(
    aws_access_key_id: Optional[str] = None,
    aws_secret_access_key: Optional[str] = None,
    aws_region: Optional[str] = None,
    role_arn: Optional[str] = None,
    external_id: Optional[str] = None,
    session_name: str = "AegivionCloudSession",
    region_name: Optional[str] = None,
    **kwargs
) -> Tuple[boto3.Session, Dict[str, Any]]:
    """
    Create and verify a boto3 Session, raising AWSSessionError with sanitized,
    actionable error details on failure.
    """
    access_key = aws_access_key_id or os.getenv("AWS_ACCESS_KEY_ID")
    secret_key = aws_secret_access_key or os.getenv("AWS_SECRET_ACCESS_KEY")
    region = region_name or aws_region or os.getenv("AWS_REGION", "ap-south-1")

    role_arn_clean = role_arn.strip() if isinstance(role_arn, str) and role_arn.strip() else None
    external_id_clean = external_id.strip() if isinstance(external_id, str) and external_id.strip() else None

    if role_arn_clean:
        match = ROLE_ARN_REGEX.match(role_arn_clean)
        if not match:
            raise AWSSessionError(
                code="INVALID_ROLE_ARN",
                message="Invalid IAM Role ARN format. Expected arn:aws:iam::<12-digit-account-id>:role/<role-name>.",
                http_status=400,
            )
        expected_target_account = match.group(1)
    else:
        expected_target_account = None

    try:
        if access_key and secret_key:
            base_session = boto3.Session(
                aws_access_key_id=access_key,
                aws_secret_access_key=secret_key,
                region_name=region,
            )
        else:
            base_session = boto3.Session(region_name=region)
    except Exception:
        raise AWSSessionError(
            code="AWS_SESSION_INIT_ERROR",
            message="Failed to initialize AWS session.",
            http_status=500,
        )

    # 1. Cross-Account AssumeRole Flow
    if role_arn_clean:
        try:
            base_sts = base_session.client("sts", config=AWS_CLIENT_CONFIG)
            base_identity = base_sts.get_caller_identity()
            base_caller_arn = base_identity.get("Arn")
            base_account_id = base_identity.get("Account")
        except (NoCredentialsError, PartialCredentialsError):
            raise AWSSessionError(
                code="MISSING_AWS_CREDENTIALS",
                message="Backend AWS credentials are not configured (missing AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY) to perform STS AssumeRole.",
                http_status=503,
            )
        except ClientError as exc:
            raise _map_aws_client_error(exc, stage="base_identity")
        except (EndpointConnectionError, ConnectTimeoutError, ReadTimeoutError, BotoCoreError):
            raise AWSSessionError(
                code="AWS_NETWORK_ERROR",
                message="Network error while reaching AWS STS to verify base credentials.",
                http_status=502,
            )

        expected_base_account = os.getenv("AWS_EXPECTED_ACCOUNT_ID")
        if expected_base_account and base_account_id and base_account_id != expected_base_account.strip():
            raise AWSSessionError(
                code="WRONG_BASE_AWS_ACCOUNT",
                message=f"Backend base AWS account ({base_account_id}) does not match configured AWS_EXPECTED_ACCOUNT_ID.",
                http_status=500,
            )

        expected_base_arn = os.getenv("AWS_EXPECTED_CALLER_ARN")
        if expected_base_arn and base_caller_arn and base_caller_arn != expected_base_arn.strip():
            raise AWSSessionError(
                code="WRONG_BASE_CALLER_IDENTITY",
                message=f"Backend base AWS caller ARN ({base_caller_arn}) does not match configured AWS_EXPECTED_CALLER_ARN.",
                http_status=500,
            )

        assume_params: Dict[str, Any] = {
            "RoleArn": role_arn_clean,
            "RoleSessionName": session_name,
        }
        if external_id_clean:
            assume_params["ExternalId"] = external_id_clean

        try:
            logger.info("Assuming cross-account IAM role %s (external_id_present=%s)", role_arn_clean, bool(external_id_clean))
            response = base_sts.assume_role(**assume_params)
            creds = response["Credentials"]

            assumed_session = boto3.Session(
                aws_access_key_id=creds["AccessKeyId"],
                aws_secret_access_key=creds["SecretAccessKey"],
                aws_session_token=creds["SessionToken"],
                region_name=region,
            )

            assumed_sts = assumed_session.client("sts", config=AWS_CLIENT_CONFIG)
            assumed_identity = assumed_sts.get_caller_identity()
            assumed_account = assumed_identity.get("Account")
            if expected_target_account and assumed_account and assumed_account != expected_target_account:
                raise AWSSessionError(
                    code="ACCOUNT_ID_MISMATCH",
                    message="Assumed role account ID does not match the target Role ARN account ID.",
                    http_status=400,
                )

            return assumed_session, {
                "base_identity": base_identity,
                "assumed_identity": assumed_identity,
                "account_id": assumed_account,
            }
        except AWSSessionError:
            raise
        except ClientError as exc:
            raise _map_aws_client_error(
                exc,
                stage="assume_role",
                base_caller_arn=base_caller_arn,
                has_external_id=bool(external_id_clean),
            )
        except (EndpointConnectionError, ConnectTimeoutError, ReadTimeoutError, BotoCoreError):
            raise AWSSessionError(
                code="AWS_NETWORK_ERROR",
                message="Network error while calling AWS STS AssumeRole.",
                http_status=502,
            )
        except KeyError:
            raise AWSSessionError(
                code="AWS_STS_ERROR",
                message="AWS STS AssumeRole returned an incomplete credential response.",
                http_status=502,
            )

    # 2. Direct Credential Flow
    if not access_key or not secret_key:
        try:
            sts = base_session.client("sts", config=AWS_CLIENT_CONFIG)
            identity = sts.get_caller_identity()
            return base_session, {
                "base_identity": identity,
                "assumed_identity": None,
                "account_id": identity.get("Account"),
            }
        except (NoCredentialsError, PartialCredentialsError):
            raise AWSSessionError(
                code="MISSING_AWS_CREDENTIALS",
                message="AWS credentials are missing. Provide Role ARN or Access/Secret keys.",
                http_status=400,
            )
        except ClientError as exc:
            raise _map_aws_client_error(exc, stage="base_identity")
        except (EndpointConnectionError, ConnectTimeoutError, ReadTimeoutError, BotoCoreError):
            raise AWSSessionError(
                code="AWS_NETWORK_ERROR",
                message="Network error while contacting AWS STS.",
                http_status=502,
            )

    try:
        sts = base_session.client("sts", config=AWS_CLIENT_CONFIG)
        identity = sts.get_caller_identity()
        return base_session, {
            "base_identity": identity,
            "assumed_identity": None,
            "account_id": identity.get("Account"),
        }
    except ClientError as exc:
        raise _map_aws_client_error(exc, stage="base_identity")
    except (EndpointConnectionError, ConnectTimeoutError, ReadTimeoutError, BotoCoreError):
        raise AWSSessionError(
            code="AWS_NETWORK_ERROR",
            message="Network error while contacting AWS STS.",
            http_status=502,
        )


def get_aws_session(
    aws_access_key_id: Optional[str] = None,
    aws_secret_access_key: Optional[str] = None,
    aws_region: Optional[str] = None,
    role_arn: Optional[str] = None,
    external_id: Optional[str] = None,
    session_name: str = "AegivionCloudSession",
    region_name: Optional[str] = None,
    raise_on_error: bool = False,
    **kwargs
) -> Optional[boto3.Session]:
    """
    Creates and returns a boto3 Session configured with adaptive backoff retries.
    Supports direct AWS credentials and cross-account IAM Role assumption (STS AssumeRole).
    """
    try:
        session, _ = verify_and_create_aws_session(
            aws_access_key_id=aws_access_key_id,
            aws_secret_access_key=aws_secret_access_key,
            aws_region=aws_region,
            role_arn=role_arn,
            external_id=external_id,
            session_name=session_name,
            region_name=region_name,
            **kwargs
        )
        return session
    except AWSSessionError as err:
        logger.error("AWS session verification failed [%s]: %s", err.code, err.message)
        if raise_on_error:
            raise
        return None
    except Exception as exc:
        logger.error("Unexpected AWS session initialization failure: %s", type(exc).__name__)
        if raise_on_error:
            raise AWSSessionError(
                code="AWS_STS_ERROR",
                message="Unexpected error while verifying AWS credentials.",
                http_status=502,
            )
        return None
