import os
import secrets
import string
import hashlib
import time
import math

class SecureEntropyDRBG:
    """
    A cryptographically secure Deterministic Random Bit Generator (DRBG)
    that mixes username, timestamp, os.urandom(), and secrets.token_bytes()
    into a seed and generates a secure pseudorandom byte stream.
    
    This is used to select characters and perform a secure Fisher-Yates shuffle
    without using the standard (non-cryptographically-secure) 'random' module.
    """
    def __init__(self, username: str):
        # 1. Gather diverse entropy sources
        timestamp = str(time.time_ns()).encode('utf-8')
        user_bytes = username.encode('utf-8')
        urandom_bytes = os.urandom(32)        # OS-level CSPRNG entropy
        secrets_bytes = secrets.token_bytes(32)  # Python secrets module entropy
        
        # 2. Combine and hash the inputs using SHA-512 to create a 64-byte seed pool
        hasher = hashlib.sha512()
        hasher.update(user_bytes)
        hasher.update(timestamp)
        hasher.update(urandom_bytes)
        hasher.update(secrets_bytes)
        self.entropy_pool = hasher.digest()
        
        # Initialize internal counter and buffer for the byte stream
        self.counter = 0
        self.byte_buffer = b""
        
    def _fill_buffer(self):
        """Generates the next block of entropy using SHA-256 in counter mode."""
        h = hashlib.sha256(self.entropy_pool + str(self.counter).encode('utf-8')).digest()
        self.byte_buffer += h
        self.counter += 1
        
    def get_byte(self) -> int:
        """Retrieves a single byte from the secure entropy stream."""
        if not self.byte_buffer:
            self._fill_buffer()
        val = self.byte_buffer[0]
        self.byte_buffer = self.byte_buffer[1:]
        return val
        
    def randbelow(self, n: int) -> int:
        """
        Generates a secure random integer in the range [0, n) using rejection sampling.
        Rejection sampling completely avoids modulo bias.
        """
        if n <= 0:
            raise ValueError("Range must be positive")
        if n == 1:
            return 0
            
        # Determine number of bits and bytes required for the range
        num_bits = (n - 1).bit_length()
        num_bytes = (num_bits + 7) // 8
        
        while True:
            # Accumulate bytes from the DRBG stream
            val_bytes = b""
            for _ in range(num_bytes):
                val_bytes += bytes([self.get_byte()])
            
            val = int.from_bytes(val_bytes, 'big')
            
            # Mask the value to match the bit length to reduce rejection rate
            mask = (1 << num_bits) - 1
            val &= mask
            
            # Reject values outside the range
            if val < n:
                return val
                
    def choice(self, sequence):
        """Selects a random element from a non-empty sequence."""
        if not sequence:
            raise ValueError("Sequence cannot be empty")
        idx = self.randbelow(len(sequence))
        return sequence[idx]
        
    def shuffle(self, lst: list):
        """Shuffles a list in-place using the Fisher-Yates algorithm."""
        n = len(lst)
        for i in range(n - 1, 0, -1):
            j = self.randbelow(i + 1)
            lst[i], lst[j] = lst[j], lst[i]

def generate_secure_password(username: str, length: int = 16) -> str:
    """
    Generates a secure password based on username and mixed entropy sources.
    
    Guarantees:
    - Min 2 uppercase letters
    - Min 2 lowercase letters
    - Min 2 digits
    - Min 2 ASCII symbols: !@#$%^&*()_+-={}[]|:;<>?/.~
    - Total length of `length` (default: 16)
    - Completely shuffled using a cryptographically secure DRBG
    """
    if length < 8:
        length = 16  # Force minimum length of 16 if set too low
        
    # Initialize the secure DRBG with username and random seed material
    drbg = SecureEntropyDRBG(username)
    
    # Allowed character pools
    uppercase_pool = string.ascii_uppercase
    lowercase_pool = string.ascii_lowercase
    digits_pool = string.digits
    symbols_pool = "!@#$%^&*()_+-={}[]|:;<>?/.~"
    
    # Combined pool for the remaining characters
    combined_pool = uppercase_pool + lowercase_pool + digits_pool + symbols_pool
    
    password_chars = []
    
    # Ensure minimum requirements are met (2 of each class)
    for _ in range(2):
        password_chars.append(drbg.choice(uppercase_pool))
    for _ in range(2):
        password_chars.append(drbg.choice(lowercase_pool))
    for _ in range(2):
        password_chars.append(drbg.choice(digits_pool))
    for _ in range(2):
        password_chars.append(drbg.choice(symbols_pool))
        
    # Fill the remaining slots with random choices from the combined pool
    remaining_len = length - len(password_chars)
    for _ in range(remaining_len):
        password_chars.append(drbg.choice(combined_pool))
        
    # Shuffle the characters using our custom cryptographically secure Fisher-Yates implementation
    drbg.shuffle(password_chars)
    
    return "".join(password_chars)

def calculate_entropy(password: str) -> tuple[float, str]:
    """
    Calculates the Shannon/Pool entropy of a password and classifies its strength.
    
    Entropy Formula: E = L * log2(R)
    L = password length
    R = character pool size based on character classes present
    """
    if not password:
        return 0.0, "Weak"
        
    length = len(password)
    
    # Detect which character pools are present in the password
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digits = any(c.isdigit() for c in password)
    
    symbols_list = "!@#$%^&*()_+-={}[]|:;<>?/.~"
    has_symbols = any(c in symbols_list for c in password)
    
    # Calculate search space size (R)
    pool_size = 0
    if has_upper:
        pool_size += 26
    if has_lower:
        pool_size += 26
    if has_digits:
        pool_size += 10
    if has_symbols:
        pool_size += len(symbols_list)
        
    if pool_size == 0:
        return 0.0, "Weak"
        
    # Calculate entropy in bits
    entropy = length * math.log2(pool_size)
    
    # Classify strength according to industry standards
    if entropy < 40:
        strength = "Weak"
    elif entropy < 60:
        strength = "Medium"
    elif entropy < 80:
        strength = "Strong"
    else:
        strength = "Very Strong"
        
    return round(entropy, 2), strength
