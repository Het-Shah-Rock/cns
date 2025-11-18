# -*- coding: utf-8 -*-
"""CCN_EXP_1_2024301024.py"""

def euclidean_algorithm_tabular(r1, r2):
    """
    Euclidean algorithm using the tabular method to find the GCD of two numbers.
    """
    table = []
    while r2 != 0:
        q = r1 // r2
        r = r1 % r2
        table.append([q, r1, r2, r])
        r1 = r2
        r2 = r
    return table, r1
def display_euclidean_table(table):
    print("| q | r1 | r2 | r |")
    print("|---|----|----|---|")
    for row in table:
        print(f"| {row[0]} | {row[1]} | {row[2]} | {row[3]} |")
num1 = int(input("Enter the first number: "))
num2 = int(input("Enter the second number: "))
if num1 < num2:
    num1, num2 = num2, num1
euclidean_table, gcd = euclidean_algorithm_tabular(num1, num2)
display_euclidean_table(euclidean_table)
print(f"\nThe Greatest Common Divisor (GCD) of {num1} and {num2} is: {gcd}")



"""code for the Extended Euclidean algorithm using the tabular method."""

def extended_euclidean_algorithm_tabular(a, b):
    table = []
    r1, r2 = a, b
    s1, s2 = 1, 0
    t1, t2 = 0, 1

    while r2 != 0:
        q = r1 // r2
        r = r1 % r2
        s = s1 - q * s2
        t = t1 - q * t2
        table.append([q, r1, r2, r, s1, s2, s, t1, t2, t])
        r1, r2 = r2, r
        s1, s2 = s2, s
        t1, t2 = t2, t

    return table, (r1, s1, t1)

def display_extended_euclidean_table(table):
    print("| q | r1 | r2 | r | s1 | s2 | s | t1 | t2 | t |")
    print("|---|----|----|---|----|----|---|----|----|---|")
    for row in table:
        print(f"| {row[0]} | {row[1]} | {row[2]} | {row[3]} | {row[4]} | {row[5]} | {row[6]} | {row[7]} | {row[8]} | {row[9]} |")
# Get input from the user
num1 = int(input("Enter the first number: "))
num2 = int(input("Enter the second number: "))
original_num1, original_num2 = num1, num2
if num1 < num2:
    num1, num2 = num2, num1
extended_euclidean_table, result = extended_euclidean_algorithm_tabular(original_num1, original_num2)
gcd, s, t = result
display_extended_euclidean_table(extended_euclidean_table)
print(f"\nThe Greatest Common Divisor (GCD) of {original_num1} and {original_num2} is: {gcd}")
print(f"According to the Extended Euclidean Algorithm, {original_num1}*{s} + {original_num2}*{t} = {gcd}")



"""code for the Euclidean algorithm [Tabular Method] for GCD and Modular Inverse (MI)."""

def euclidean_algorithm_gcd_mi(a, b):
    table = []
    r1, r2 = a, b
    t1, t2 = 0, 1

    while r2 != 0:
        q = r1 // r2
        r = r1 % r2
        t = t1 - q * t2
        table.append([q, r1, r2, r, t1, t2, t])
        r1, r2 = r2, r
        t1, t2 = t2, t

    gcd = r1
    mi = t1 if gcd == 1 else None # Modular inverse exists only if gcd is 1
    if mi is not None:
         # Adjust modular inverse to be positive
        mi = mi % b
        if mi < 0:
            mi += b

    return table, (gcd, mi)
def display_euclidean_gcd_mi_table(table):
    print("| q | r1 | r2 | r | t1 | t2 | t |")
    print("|---|----|----|---|----|----|---|")
    for row in table:
        print(f"| {row[0]} | {row[1]} | {row[2]} | {row[3]} | {row[4]} | {row[5]} | {row[6]} |")
num1 = int(input("Enter the first number (a): "))
num2 = int(input("Enter the second number (b - the modulus): "))
euclidean_mi_table, result = euclidean_algorithm_gcd_mi(num1, num2)
gcd, mi = result
display_euclidean_gcd_mi_table(euclidean_mi_table)

# Print the results
print(f"\nThe Greatest Common Divisor (GCD) of {num1} and {num2} is: {gcd}")
if mi is not None:
    print(f"The Modular Inverse of {num1} modulo {num2} is: {mi}")
    print(f"Verification: ({num1} * {mi}) % {num2} = {(num1 * mi) % num2}")
else:
    print(f"The Modular Inverse of {num1} modulo {num2} does not exist because the GCD is not 1.")

