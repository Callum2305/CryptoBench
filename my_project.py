"""
Cryptography Year 3, Project: Cryptobench
C00306572 Callum Matthews

Last updated: 01/12/26


Usage: python my_project.py results/run-1

Every timed run is written to raw.csv in the directory named on the command
line, and a description of the machine is written to environment.txt.

AI assistance in writing code in Visual Studio Code.
"""

import csv
import os
import platform
import statistics
import sys
import time
from datetime import datetime
from functools import partial

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed25519,
    mldsa,
    mlkem,
    padding,
    rsa,
    x25519,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV, ChaCha20Poly1305

# Every operation runs 101 times in a row.  Run 0 is a warm-up: it is written
# to raw.csv but left out of the statistics.  RSA key generation is slow, so it
# runs 21 times instead.
RUNS = 101
RSA_KEYGEN_RUNS = 21

# Message lengths for authenticated encryption, in bytes.
MESSAGE_LENGTHS = [64, 1024, 16384, 1048576]

# OAEP padding, with SHA-256 as the hash and inside MGF1 (Practical 8).
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

# PSS padding, with SHA-256 inside MGF1 and a salt the length of the hash (Practical 8).
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)

# Elliptic curve Diffie-Hellman, the key exchange used on the NIST curves.
ECDH = ec.ECDH()


# Timing


def benchmark(function, *args, runs=RUNS):
    """Calls function(*args) several times in a row, timing each run on its
    own, and returns the times in nanoseconds."""
    times = []
    for _ in range(runs):
        start = time.perf_counter_ns()
        result = function(*args)
        end = time.perf_counter_ns()
        times.append(end - start)
        # Free the result only after reading the clock, so freeing it is not timed.
        del result
    return times


def benchmark_encrypt(cipher, message, runs=RUNS):
    """Times encryption like benchmark(), but with a fresh random 12-byte nonce
    for each run, generated before the clock starts."""
    times = []
    for _ in range(runs):
        nonce = os.urandom(12)
        start = time.perf_counter_ns()
        ciphertext = cipher.encrypt(nonce, message, None)
        end = time.perf_counter_ns()
        times.append(end - start)
        del ciphertext
    return times


def record(writer, part, algorithm, operation, message_bytes, times):
    """Writes one row per run to raw.csv and prints the median, leaving out
    the warm-up run."""
    for run, nanoseconds in enumerate(times):
        writer.writerow([part, algorithm, operation, message_bytes, run, nanoseconds])
    median_ms = statistics.median(times[1:]) / 1e6
    size = f"{message_bytes} B" if part == "aead" else ""
    print(f"  {operation:<12} {size:>10}  median {median_ms:12.4f} ms")


# Key establishment


# RSA as a KEM (Practical 8): Alice encrypts a fresh random secret under Bob's
# public key with OAEP, and only Bob can decrypt it.
def rsa_encapsulate(public_key):
    # 32 random bytes, so the secret can serve directly as an AES-256 key.
    secret = os.urandom(32)
    return secret, public_key.encrypt(secret, OAEP)


def rsa_decapsulate(private_key, encapsulation):
    return private_key.decrypt(encapsulation, OAEP)


# ECDH as a KEM (Practical 8): Alice generates an ephemeral key pair on Bob's
# curve, performs the key exchange with Bob's public key, and sends her
# ephemeral public key as an uncompressed point.
def ecdh_encapsulate(public_key):
    ephemeral = ec.generate_private_key(public_key.curve)
    secret = ephemeral.exchange(ECDH, public_key)
    encapsulation = ephemeral.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return secret, encapsulation


def ecdh_decapsulate(private_key, encapsulation):
    # Bob loads Alice's ephemeral public key from the bytes and does the exchange.
    ephemeral_public_key = ec.EllipticCurvePublicKey.from_encoded_point(
        private_key.curve, encapsulation
    )
    return private_key.exchange(ECDH, ephemeral_public_key)


# X25519 as a KEM, as in the hybrid KEM of Practical 11: the encapsulation is
# the raw 32 bytes of Alice's ephemeral public key.
def x25519_encapsulate(public_key):
    ephemeral = x25519.X25519PrivateKey.generate()
    secret = ephemeral.exchange(public_key)
    return secret, ephemeral.public_key().public_bytes_raw()


def x25519_decapsulate(private_key, encapsulation):
    ephemeral_public_key = x25519.X25519PublicKey.from_public_bytes(encapsulation)
    return private_key.exchange(ephemeral_public_key)


# ML-KEM (Practical 11) has its own encapsulate and decapsulate methods.
def mlkem_encapsulate(public_key):
    return public_key.encapsulate()


def mlkem_decapsulate(private_key, ciphertext):
    return private_key.decapsulate(ciphertext)


# Key generation for each RSA key size and NIST curve.  RSA keys use the
# public exponent 65537, as in Practical 8.
rsa_3072_keygen = partial(rsa.generate_private_key, public_exponent=65537, key_size=3072)
rsa_7680_keygen = partial(rsa.generate_private_key, public_exponent=65537, key_size=7680)
p256_keygen = partial(ec.generate_private_key, ec.SECP256R1())
p384_keygen = partial(ec.generate_private_key, ec.SECP384R1())
p521_keygen = partial(ec.generate_private_key, ec.SECP521R1())

# The key establishment algorithms of Table 1: name, keygen, encapsulate, decapsulate.
KEMS = [
    ("RSA-OAEP-3072", rsa_3072_keygen, rsa_encapsulate, rsa_decapsulate),
    ("RSA-OAEP-7680", rsa_7680_keygen, rsa_encapsulate, rsa_decapsulate),
    ("ECDH-P-256", p256_keygen, ecdh_encapsulate, ecdh_decapsulate),
    ("ECDH-P-384", p384_keygen, ecdh_encapsulate, ecdh_decapsulate),
    ("ECDH-P-521", p521_keygen, ecdh_encapsulate, ecdh_decapsulate),
    ("X25519", x25519.X25519PrivateKey.generate, x25519_encapsulate, x25519_decapsulate),
    ("ML-KEM-768", mlkem.MLKEM768PrivateKey.generate, mlkem_encapsulate, mlkem_decapsulate),
    ("ML-KEM-1024", mlkem.MLKEM1024PrivateKey.generate, mlkem_encapsulate, mlkem_decapsulate),
]


def benchmark_kems(writer):
    for name, keygen, encapsulate, decapsulate in KEMS:
        print(name)
        keygen_runs = RSA_KEYGEN_RUNS if name.startswith("RSA") else RUNS
        record(writer, "kem", name, "keygen", 0, benchmark(keygen, runs=keygen_runs))

        # Bob's key pair and one ciphertext, made outside the timing and used
        # in every run.  Check that Alice and Bob agree on the secret.
        private_key = keygen()
        public_key = private_key.public_key()
        secret, ciphertext = encapsulate(public_key)
        assert decapsulate(private_key, ciphertext) == secret

        record(writer, "kem", name, "encapsulate", 0, benchmark(encapsulate, public_key))
        record(writer, "kem", name, "decapsulate", 0, benchmark(decapsulate, private_key, ciphertext))


# Digital signatures


# The signature algorithms of Table 2: name, keygen, and the arguments that
# follow the message in sign() and verify().  ECDSA uses a hash as strong as
# its curve (Practical 8); Ed25519 and ML-DSA take the message directly.
SIGNATURES = [
    ("RSA-PSS-3072", rsa_3072_keygen, (PSS, hashes.SHA256())),
    ("RSA-PSS-7680", rsa_7680_keygen, (PSS, hashes.SHA256())),
    ("ECDSA-P-256", p256_keygen, (ec.ECDSA(hashes.SHA256()),)),
    ("ECDSA-P-384", p384_keygen, (ec.ECDSA(hashes.SHA384()),)),
    ("ECDSA-P-521", p521_keygen, (ec.ECDSA(hashes.SHA512()),)),
    ("Ed25519", ed25519.Ed25519PrivateKey.generate, ()),
    ("ML-DSA-44", mldsa.MLDSA44PrivateKey.generate, ()),
    ("ML-DSA-65", mldsa.MLDSA65PrivateKey.generate, ()),
    ("ML-DSA-87", mldsa.MLDSA87PrivateKey.generate, ()),
]


def benchmark_signatures(writer):
    # One random 1 KiB message, signed in every run of every algorithm.
    message = os.urandom(1024)

    for name, keygen, options in SIGNATURES:
        print(name)
        keygen_runs = RSA_KEYGEN_RUNS if name.startswith("RSA") else RUNS
        record(writer, "signature", name, "keygen", 0, benchmark(keygen, runs=keygen_runs))

        # One key pair and one signature, made outside the timing.  verify()
        # raises an exception if the signature is invalid.
        private_key = keygen()
        public_key = private_key.public_key()
        signature = private_key.sign(message, *options)
        public_key.verify(signature, message, *options)

        record(writer, "signature", name, "sign", 0, benchmark(private_key.sign, message, *options))
        record(
            writer,
            "signature",
            name,
            "verify",
            0,
            benchmark(public_key.verify, signature, message, *options),
        )


# Authenticated encryption


# The authenticated ciphers of Table 3 (Practical 10): name, class, key length in bytes.
AEADS = [
    ("AES-128-GCM", AESGCM, 16),
    ("AES-256-GCM", AESGCM, 32),
    ("ChaCha20-Poly1305", ChaCha20Poly1305, 32),
    ("AES-256-GCM-SIV", AESGCMSIV, 32),
]


def benchmark_aeads(writer):
    for name, cipher_class, key_length in AEADS:
        print(name)
        for message_bytes in MESSAGE_LENGTHS:
            # A fresh random key and message for each algorithm and length.
            cipher = cipher_class(os.urandom(key_length))
            message = os.urandom(message_bytes)

            # One ciphertext, made before starting, is decrypted in every run.
            # There is no associated data.
            nonce = os.urandom(12)
            ciphertext = cipher.encrypt(nonce, message, None)
            assert cipher.decrypt(nonce, ciphertext, None) == message

            record(writer, "aead", name, "encrypt", message_bytes, benchmark_encrypt(cipher, message))
            record(
                writer,
                "aead",
                name,
                "decrypt",
                message_bytes,
                benchmark(cipher.decrypt, nonce, ciphertext, None),
            )


# The machine


def cpu_info():
    """Reads the first processor's entries from /proc/cpuinfo (Linux only)."""
    fields = {}
    try:
        with open("/proc/cpuinfo") as file:
            for line in file:
                key, _, value = line.partition(":")
                fields.setdefault(key.strip(), value.strip())
    except OSError:
        pass
    return fields


def memory():
    """Returns the total memory in GiB, where the system reports it."""
    try:
        total = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (AttributeError, ValueError, OSError):
        return "unknown"
    return f"{total / 2**30:.1f} GiB"


def read_line(path):
    """Returns the first line of a small system file, or None if it is missing."""
    try:
        with open(path) as file:
            return file.readline().strip()
    except OSError:
        return None


def power_source():
    """Reports whether a Linux laptop is on mains power or on battery, since
    the CPU's clock speed, and so every time, depends on it."""
    supplies = "/sys/class/power_supply"
    if not os.path.isdir(supplies):
        return "unknown"
    chargers, battery = [], False
    for name in os.listdir(supplies):
        kind = read_line(os.path.join(supplies, name, "type"))
        if kind in ("Mains", "USB"):
            chargers.append(read_line(os.path.join(supplies, name, "online")))
        battery = battery or kind == "Battery"
    if "1" in chargers:
        return "mains"
    return "battery" if battery else "unknown"


def cpu_governor():
    """Reports the Linux CPU frequency governor and its energy preference."""
    cpufreq = "/sys/devices/system/cpu/cpu0/cpufreq"
    governor = read_line(os.path.join(cpufreq, "scaling_governor")) or "unknown"
    preference = read_line(os.path.join(cpufreq, "energy_performance_preference"))
    return governor + (f" (energy preference: {preference})" if preference else "")


def describe_environment():
    """Returns the details that Part 1 of the report needs, one per line.
    Check them by hand, especially inside a virtual machine."""
    info = cpu_info()
    # x86 lists "model name"; a Raspberry Pi lists "Model".
    cpu_model = info.get("model name") or info.get("Model") or platform.processor() or "unknown"
    return [
        "Date: " + datetime.now().isoformat(timespec="seconds"),
        "CPU model: " + cpu_model,
        "Architecture: " + platform.machine(),
        "Physical cores: " + info.get("cpu cores", "unknown"),
        "Logical CPUs: " + str(os.cpu_count()),
        "Memory: " + memory(),
        "Power source: " + power_source(),
        "CPU frequency governor: " + cpu_governor(),
        "Operating system: " + platform.platform(),
        "Python: " + platform.python_version(),
        "pyca/cryptography: " + cryptography.__version__,
        "OpenSSL: " + backend.openssl_version_text(),
    ]


def main():
    if len(sys.argv) != 2:
        print("Usage: python my_project.py <output directory>")
        sys.exit(1)

    # The project asks for pyca/cryptography 50 or later, installed with pip.
    if int(cryptography.__version__.split(".")[0]) < 50:
        sys.exit("pyca/cryptography 50 or later is needed, found " + cryptography.__version__)

    output_directory = sys.argv[1]
    os.makedirs(output_directory, exist_ok=True)

    environment = describe_environment()
    print("\n".join(environment))
    print()
    with open(os.path.join(output_directory, "environment.txt"), "w") as file:
        file.write("\n".join(environment) + "\n")

    started = time.perf_counter()
    with open(os.path.join(output_directory, "raw.csv"), "w", newline="") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(["part", "algorithm", "operation", "message_bytes", "run", "nanoseconds"])
        benchmark_kems(writer)
        benchmark_signatures(writer)
        benchmark_aeads(writer)

    minutes = (time.perf_counter() - started) / 60
    print()
    print(f"Finished in {minutes:.1f} minutes. Results are in {output_directory}")


if __name__ == "__main__":
    main()
