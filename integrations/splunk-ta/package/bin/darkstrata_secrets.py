# Splunk ships Python 3.9 linked against OpenSSL 1.0.2 which cannot negotiate
# modern TLS cipher suites. Re-exec once with LD_LIBRARY_PATH pointing to the
# system OpenSSL 1.1.1+ so the ssl module can handle TLS 1.2+.
# Also set REQUESTS_CA_BUNDLE so requests finds the system CA certificates.
import os  # noqa: E402
import sys  # noqa: E402

_SYSTEM_SSL_DIR = "/usr/lib64"
_SYSTEM_CA_BUNDLE = "/etc/pki/tls/certs/ca-bundle.crt"

if os.environ.get("_DARKSTRATA_SSL_BOOTSTRAPPED") != "1" and os.path.exists(
    os.path.join(_SYSTEM_SSL_DIR, "libssl.so.1.1")
):
    os.environ["_DARKSTRATA_SSL_BOOTSTRAPPED"] = "1"
    os.environ["LD_LIBRARY_PATH"] = _SYSTEM_SSL_DIR + ":" + os.environ.get("LD_LIBRARY_PATH", "")
    if os.path.exists(_SYSTEM_CA_BUNDLE):
        os.environ["REQUESTS_CA_BUNDLE"] = _SYSTEM_CA_BUNDLE
    os.execv(sys.executable, [sys.executable] + sys.argv)

import import_declare_test  # noqa: F401

import json
import logging
import sys
from datetime import datetime, timezone

import requests
from solnlib import conf_manager
from solnlib.modular_input import checkpointer
from splunklib import modularinput as smi

from darkstrata_inputs import (
    DarkStrataAPIClient,
    SOURCETYPE_SECRET,
)

APP_NAME = "TA-darkstrata"
CHECKPOINT_COLLECTION = "ta_darkstrata_checkpoints"
HTTP_FORBIDDEN = 403


class DarkStrataSecrets(smi.Script):
    def get_scheme(self):
        scheme = smi.Scheme("darkstrata_secrets")
        scheme.description = "DarkStrata Exposed Secrets"
        scheme.use_external_validation = True
        scheme.streaming_mode_xml = True
        scheme.use_single_instance = False

        scheme.add_argument(smi.Argument("name", title="Name", required_on_create=True))
        scheme.add_argument(smi.Argument("account", required_on_create=True))
        scheme.add_argument(smi.Argument("hash_emails", required_on_create=False))
        return scheme

    def validate_input(self, definition):
        return

    def stream_events(self, inputs, ew):
        logger = logging.getLogger("ta_darkstrata_secrets")
        logger.setLevel(logging.INFO)

        for input_name, input_item in inputs.inputs.items():
            session_key = inputs.metadata.get("session_key", "")
            account_name = input_item.get("account")
            hash_emails = input_item.get("hash_emails", "0") in ("1", "true", True)
            index = input_item.get("index", "default")

            logger.info("Starting exposed secrets collection for account: %s", account_name)

            try:
                cfm = conf_manager.ConfManager(
                    session_key,
                    APP_NAME,
                    realm=f"__REST_CREDENTIAL__#{APP_NAME}#configs/conf-ta_darkstrata_account",
                )
                account_config = cfm.get_conf("ta_darkstrata_account").get(account_name, {})
            except Exception as e:
                logger.error("Failed to get account config: %s", e)
                continue

            api_base_url = account_config.get("api_base_url")
            api_key = account_config.get("api_key")
            if not api_base_url or not api_key:
                logger.error("Missing API configuration for account: %s", account_name)
                continue

            proxy_settings = None
            try:
                settings_cfm = conf_manager.ConfManager(session_key, APP_NAME)
                proxy_settings = settings_cfm.get_conf("ta_darkstrata_settings").get("proxy", {})
            except Exception:
                pass

            client = DarkStrataAPIClient(
                api_base_url=api_base_url,
                api_key=api_key,
                proxy_settings=proxy_settings,
                logger=logger,
            )

            # Own keyset cursor, separate from the indicators and alerts checkpoints
            checkpoint_key = f"darkstrata_secrets_{input_name}"
            ckpt = _checkpointer(session_key)
            checkpoint = _load_checkpoint(ckpt, checkpoint_key)
            cursor = checkpoint.get("cursor")
            logger.info("Starting sync from cursor: %s", cursor)

            event_count = 0
            try:
                for indicators, next_cursor in client.fetch_secrets(cursor=cursor, hash_emails=hash_emails):
                    for indicator in indicators:
                        ew.write_event(
                            smi.Event(
                                data=json.dumps(indicator),
                                time=_parse_timestamp(indicator.get("created")),
                                index=index,
                                sourcetype=SOURCETYPE_SECRET,
                            )
                        )
                        event_count += 1
                    # Checkpoint after every page so a failure never re-ingests written pages
                    cursor = next_cursor
                    _save_checkpoint(
                        ckpt,
                        checkpoint_key,
                        {
                            "cursor": cursor,
                            "last_run": datetime.now(timezone.utc).isoformat(),
                            "event_count": event_count,
                        },
                        logger,
                    )
            except requests.exceptions.HTTPError as e:
                if e.response is None or e.response.status_code != HTTP_FORBIDDEN:
                    logger.error("Error collecting exposed secrets: %s", e)
                    raise
                # Plan without exposed secrets (or a key without siem:read): warn once, then stay quiet
                level = logging.DEBUG if checkpoint.get("forbidden") else logging.WARNING
                logger.log(
                    level,
                    "Exposed secrets are not available to account %s (HTTP 403: not on the plan, "
                    "or the API key lacks siem:read). Skipping until they are.",
                    account_name,
                )
                _save_checkpoint(ckpt, checkpoint_key, {**checkpoint, "forbidden": True}, logger)
                continue
            except Exception as e:
                logger.error("Error collecting exposed secrets: %s", e)
                raise

            logger.info("Collected %d exposed secret events", event_count)


def _checkpointer(session_key):
    try:
        return checkpointer.KVStoreCheckpointer(
            collection_name=CHECKPOINT_COLLECTION,
            session_key=session_key,
            app=APP_NAME,
        )
    except Exception:
        return None


def _load_checkpoint(ckpt, key):
    try:
        return (ckpt.get(key) if ckpt else None) or {}
    except Exception:
        return {}


def _save_checkpoint(ckpt, key, data, logger):
    try:
        if ckpt:
            ckpt.update(key, data)
    except Exception as e:
        logger.error("Failed to save checkpoint: %s", e)


def _parse_timestamp(timestamp_str):
    if not timestamp_str:
        return None
    try:
        dt = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
        return dt.timestamp()
    except ValueError:
        return None


if __name__ == "__main__":
    sys.exit(DarkStrataSecrets().run(sys.argv))
