# Let's create a comprehensive list of common password weaknesses and security patterns for our application
import json

# Common password weaknesses and patterns
password_analysis_data = {
    "common_passwords": [
        "123456", "123456789", "12345678", "password", "qwerty123", "qwerty1", 
        "111111", "12345", "secret", "123123", "1234567890", "1234567", "000000", 
        "qwerty", "abc123", "password1", "iloveyou", "11111111", "dragon", "monkey",
        "password123", "admin", "welcome", "guest", "login", "passw0rd", "letmein",
        "master", "shadow", "sunshine", "princess", "azerty", "trustno1", "football"
    ],
    
    "common_patterns": {
        "sequential_numbers": ["123", "234", "345", "456", "567", "678", "789", "890"],
        "repeated_chars": ["aaa", "111", "!!!", "...", "---", "000"],
        "keyboard_patterns": ["qwerty", "asdf", "zxcv", "qaz", "wsx", "edc", "rfv"],
        "common_substitutions": {
            "a": "@", "e": "3", "i": "1", "o": "0", "s": "$", "t": "7", "l": "1"
        }
    },
    
    "strength_criteria": {
        "length": {
            "minimum": 8,
            "good": 12,
            "excellent": 16
        },
        "character_sets": {
            "lowercase": "abcdefghijklmnopqrstuvwxyz",
            "uppercase": "ABCDEFGHIJKLMNOPQRSTUVWXYZ", 
            "digits": "0123456789",
            "special": "!@#$%^&*()_+-=[]{}|;:,.<>?~`"
        }
    },
    
    "security_recommendations": [
        "Use a password manager to generate and store unique passwords",
        "Create long passphrases with 4-6 random words",
        "Avoid personal information like names, dates, or locations",
        "Don't reuse passwords across multiple accounts",
        "Enable two-factor authentication when available",
        "Regularly update passwords for critical accounts",
        "Avoid common patterns like sequential numbers or keyboard walks",
        "Consider using Unicode characters for increased entropy"
    ],
    
    "common_weaknesses": [
        "Password too short (less than 8 characters)",
        "Contains personal information",
        "Uses common dictionary words",
        "Contains repeated characters or patterns",
        "Uses predictable substitutions (@ for a, 3 for e)",
        "Based on keyboard patterns",
        "Contains sequential numbers or letters",
        "Is a common password found in breaches",
        "Lacks character diversity",
        "Uses dates in predictable formats"
    ]
}

# Save this data for our application
print("Password analysis data structure created:")
print(f"Common passwords: {len(password_analysis_data['common_passwords'])}")
print(f"Security recommendations: {len(password_analysis_data['security_recommendations'])}")
print(f"Common weaknesses: {len(password_analysis_data['common_weaknesses'])}")