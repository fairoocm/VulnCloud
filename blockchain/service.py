
"""Ethereum Sepolia integration for VulnCloud report integrity.

Uses JSON-RPC through requests. No wallet private keys or Web3.py required.
"""

import os
import re
from pathlib import Path

import requests
from dotenv import load_dotenv
from eth_hash.auto import keccak

PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env")

# Solidity function selectors for the deployed contract.
OWNER_SELECTOR = "0x8da5cb5b"
ANCHOR_REPORT_SELECTOR = "0xe1510af3"
VERIFY_REPORT_SELECTOR = "0x1fd22601"

RPC_TIMEOUT = 20
EXPECTED_CHAIN_ID = 11155111


def _settings():
    rpc_url = os.getenv("BLOCKCHAIN_RPC_URL", "").strip()
    contract = os.getenv("BLOCKCHAIN_CONTRACT_ADDRESS", "").strip()
    chain_id_text = os.getenv("BLOCKCHAIN_CHAIN_ID", "").strip()

    if not rpc_url or not contract or not chain_id_text:
        raise RuntimeError("Blockchain configuration is incomplete.")

    if not rpc_url.startswith("https://"):
        raise RuntimeError("Blockchain RPC must use HTTPS.")

    if not re.fullmatch(r"0x[a-fA-F0-9]{40}", contract):
        raise RuntimeError("Invalid blockchain contract address.")

    try:
        chain_id = int(chain_id_text)
    except ValueError as exc:
        raise RuntimeError("Invalid blockchain chain ID.") from exc

    if chain_id != EXPECTED_CHAIN_ID:
        raise RuntimeError("VulnCloud is configured for Ethereum Sepolia only.")

    return rpc_url, contract, chain_id


def _rpc(method, params):
    rpc_url, _, _ = _settings()

    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    }

    try:
        response = requests.post(
            rpc_url,
            json=payload,
            timeout=RPC_TIMEOUT,
        )
        response.raise_for_status()
        data = response.json()
    except requests.RequestException as exc:
        raise RuntimeError("Unable to communicate with the Sepolia RPC.") from exc
    except ValueError as exc:
        raise RuntimeError("The Sepolia RPC returned invalid JSON.") from exc

    if "error" in data:
        raise RuntimeError(
            "Sepolia RPC error: " + str(data["error"].get("message", "Unknown error"))
        )

    if "result" not in data:
        raise RuntimeError("The Sepolia RPC response has no result.")

    return data["result"]


def _normalize_report_hash(report_hash):
    value = str(report_hash or "").strip().lower()

    if value.startswith("0x"):
        value = value[2:]

    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("A valid 32-byte SHA-256 report hash is required.")

    return value


def _validate_network_and_contract():
    _, contract, expected_chain_id = _settings()

    actual_chain = _rpc("eth_chainId", [])
    actual_chain_id = int(actual_chain, 16)

    if actual_chain_id != expected_chain_id:
        raise RuntimeError("The configured RPC is not connected to Sepolia.")

    bytecode = _rpc("eth_getCode", [contract, "latest"])

    if not bytecode or bytecode == "0x":
        raise RuntimeError("No smart contract is deployed at the configured address.")

    owner_result = _rpc(
        "eth_call",
        [{"to": contract, "data": OWNER_SELECTOR}, "latest"],
    )

    if not isinstance(owner_result, str) or len(owner_result) < 42:
        raise RuntimeError("Unable to read the smart contract owner.")

    owner = "0x" + owner_result[-40:]

    return {
        "network": "Ethereum Sepolia",
        "chain_id": actual_chain_id,
        "contract_address": contract,
        "owner": owner,
        "bytecode_bytes": (len(bytecode) - 2) // 2,
    }


def get_blockchain_status():
    """Confirm the Sepolia network and deployed contract are available."""
    return _validate_network_and_contract()


def _read_report_record(contract, report_hash):
    calldata = VERIFY_REPORT_SELECTOR + report_hash

    result = _rpc(
        "eth_call",
        [{"to": contract, "data": calldata}, "latest"],
    )

    if not isinstance(result, str) or len(result) < 194:
        raise RuntimeError("The contract returned an invalid verification response.")

    words = result[2:]
    exists = int(words[0:64], 16) != 0
    timestamp = int(words[64:128], 16)
    anchored_by = "0x" + words[152:192]

    return {
        "exists": exists,
        "timestamp": timestamp,
        "anchored_by": anchored_by,
    }

def verify_anchor_transaction(transaction_hash, report_hash):
    """Verify a report anchoring event, including MetaMask wrapper transactions."""
    normalized_hash = _normalize_report_hash(report_hash)
    tx_hash = str(transaction_hash or "").strip()

    if not re.fullmatch(r"0x[a-fA-F0-9]{64}", tx_hash):
        raise ValueError("Invalid transaction hash.")

    status = _validate_network_and_contract()
    contract = status["contract_address"]

    transaction = _rpc("eth_getTransactionByHash", [tx_hash])

    if transaction is None:
        raise ValueError("The transaction was not found on Sepolia.")

    sender = transaction.get("from", "")

    if sender.lower() != status["owner"].lower():
        raise ValueError("The transaction sender is not the contract owner.")

    tx_chain_id = transaction.get("chainId")

    if tx_chain_id is not None and int(tx_chain_id, 16) != status["chain_id"]:
        raise ValueError("The transaction belongs to a different network.")

    receipt = _rpc("eth_getTransactionReceipt", [tx_hash])

    if receipt is None:
        raise ValueError("The transaction has not been mined yet.")

    if int(receipt.get("status", "0x0"), 16) != 1:
        raise ValueError("The blockchain transaction failed.")

    if receipt.get("transactionHash", "").lower() != tx_hash.lower():
        raise ValueError("The transaction receipt hash does not match.")

    # Verify the actual event emitted by the deployed VulnCloud contract.
    event_signature = b"ReportAnchored(bytes32,address,uint256)"
    event_topic = "0x" + keccak(event_signature).hex()
    expected_report_topic = "0x" + normalized_hash

    matching_events = []

    for log in receipt.get("logs", []):
        topics = log.get("topics", [])

        if log.get("address", "").lower() != contract.lower():
            continue

        if len(topics) != 3:
            continue

        if topics[0].lower() != event_topic.lower():
            continue

        if topics[1].lower() != expected_report_topic.lower():
            continue

        event_owner = "0x" + topics[2][-40:]

        if event_owner.lower() != sender.lower():
            continue

        event_timestamp = int(log.get("data", "0x0"), 16)

        matching_events.append({
            "anchored_by": event_owner,
            "timestamp": event_timestamp,
        })

    if len(matching_events) != 1:
        raise ValueError(
            "A matching ReportAnchored event was not found in the contract receipt."
        )

    event = matching_events[0]

    # Confirm the contract's stored mapping independently.
    record = _read_report_record(contract, normalized_hash)

    if not record["exists"]:
        raise ValueError("The report hash is not registered in the smart contract.")

    if record["anchored_by"].lower() != sender.lower():
        raise ValueError("The stored report owner does not match the transaction sender.")

    if record["timestamp"] != event["timestamp"]:
        raise ValueError("The event timestamp does not match the on-chain record.")

    return {
        "report_sha256": normalized_hash,
        "transaction_hash": tx_hash,
        "chain_id": status["chain_id"],
        "contract_address": contract,
        "anchored_by": sender,
        "block_number": int(receipt["blockNumber"], 16),
        "anchored_at": record["timestamp"],
    }
