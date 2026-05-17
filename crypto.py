import random
from math import gcd

import random

def is_probable_prime(num, rounds=5):
    """Check if a number is probably prime using the Miller-Rabin primality test."""
    if num < 2:
        return False

    # Eliminate small divisors quickly
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]
    for prime in small_primes:
        if num % prime == 0:
            return num == prime

    # Write (num - 1) as 2^r * d
    exponent_of_two = 0
    remainder = num - 1
    while remainder % 2 == 0:
        remainder //= 2
        exponent_of_two += 1

    # Perform Miller-Rabin test
    for _ in range(rounds):
        base = random.randrange(2, num - 1)
        result = pow(base, remainder, num)

        if result in (1, num - 1):
            continue

        for _ in range(exponent_of_two - 1):
            result = pow(result, 2, num)
            if result == num - 1:
                break
        else:
            return False  # Definitely composite

    return True  # Probably prime

def generate_prime(bit_length=64):
    """Generate a probable prime number of a given bit length."""
    while True:
        candidate = random.getrandbits(bit_length)
        candidate |= 1  # Ensure candidate is odd

        if is_probable_prime(candidate):
            return candidate


def generate_rsa_keys(bits=64):
    """Generate RSA keys with validated coprime e and phi(n)"""
    p = generate_prime(bits)
    q = generate_prime(bits)
    n = p * q
    phi = (p-1) * (q-1)
    
    # Find suitable e starting with common 65537
    e = 65537
    if gcd(e, phi) != 1:
        # Fallback: find smallest odd e > 2 that's coprime with phi(n)
        e = 3
        while gcd(e, phi) != 1 and e < phi:
            e += 2
    
    d = pow(e, -1, phi)  # Modular inverse
    return (e, n), (d, n)

def rsa_encrypt(msg, pub_key):
    """Encrypt message using public key (e, n)"""
    return pow(msg, pub_key[0], pub_key[1])

def rsa_decrypt(cipher, priv_key):
    """Decrypt ciphertext using private key (d, n)"""
    return pow(cipher, priv_key[0], priv_key[1])


def caesar_encrypt(text, shift):
    """Encrypt text using Caesar cipher with given shift"""
    result = []
    for char in text:
        if char.isupper():
            result.append(chr((ord(char) + shift - 65) % 26 + 65))
        elif char.islower():
            result.append(chr((ord(char) + shift - 97) % 26 + 97))
        else:
            result.append(char)
    return ''.join(result)

def caesar_decrypt(text, shift):
    """Decrypt Caesar cipher text using given shift"""
    return caesar_encrypt(text, -shift)