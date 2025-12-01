# Create a comprehensive password strength analysis algorithm
import math
import re
import string
from typing import Dict, List, Tuple

class PasswordAnalyzer:
    def __init__(self):
        self.common_passwords = {
            "123456", "123456789", "12345678", "password", "qwerty123", "qwerty1", 
            "111111", "12345", "secret", "123123", "1234567890", "1234567", "000000", 
            "qwerty", "abc123", "password1", "iloveyou", "11111111", "dragon", "monkey",
            "password123", "admin", "welcome", "guest", "login", "passw0rd", "letmein"
        }
        
        self.keyboard_patterns = [
            "qwerty", "asdf", "zxcv", "qaz", "wsx", "edc", "rfv", "tgb", "yhn", "ujm",
            "123", "234", "345", "456", "567", "678", "789", "890", "987", "876"
        ]
        
        self.common_words = {
            "password", "admin", "user", "login", "welcome", "master", "root", "test",
            "guest", "demo", "temp", "super", "access", "secret", "private", "public"
        }
        
    def calculate_entropy(self, password: str) -> float:
        """Calculate password entropy using NIST-recommended formula"""
        if not password:
            return 0
        
        # Character set sizes
        charset_size = 0
        
        if any(c.islower() for c in password):
            charset_size += 26  # lowercase
        if any(c.isupper() for c in password):
            charset_size += 26  # uppercase  
        if any(c.isdigit() for c in password):
            charset_size += 10  # digits
        if any(c in string.punctuation for c in password):
            charset_size += len(string.punctuation)  # special chars
        if any(c.isspace() for c in password):
            charset_size += 1  # space
            
        if charset_size == 0:
            return 0
            
        # Entropy = log2(charset_size^length)
        entropy = len(password) * math.log2(charset_size)
        return entropy
    
    def check_common_passwords(self, password: str) -> bool:
        """Check if password is in common password list"""
        return password.lower() in self.common_passwords
    
    def check_keyboard_patterns(self, password: str) -> List[str]:
        """Detect keyboard patterns in password"""
        found_patterns = []
        password_lower = password.lower()
        
        for pattern in self.keyboard_patterns:
            if pattern in password_lower or pattern[::-1] in password_lower:
                found_patterns.append(pattern)
                
        return found_patterns
    
    def check_repeated_characters(self, password: str) -> List[str]:
        """Find repeated character sequences"""
        repeated = []
        
        # Check for 3+ repeated characters
        for i in range(len(password) - 2):
            if password[i] == password[i+1] == password[i+2]:
                sequence = password[i:i+3]
                if sequence not in repeated:
                    repeated.append(sequence)
                    
        return repeated
    
    def check_sequential_patterns(self, password: str) -> List[str]:
        """Find sequential character patterns"""
        sequences = []
        
        # Check for sequential numbers
        for i in range(len(password) - 2):
            if password[i:i+3].isdigit():
                nums = [int(password[i+j]) for j in range(3)]
                if nums[1] == nums[0] + 1 and nums[2] == nums[1] + 1:
                    sequences.append(password[i:i+3])
                    
        # Check for sequential letters
        for i in range(len(password) - 2):
            if password[i:i+3].isalpha():
                chars = password[i:i+3].lower()
                if ord(chars[1]) == ord(chars[0]) + 1 and ord(chars[2]) == ord(chars[1]) + 1:
                    sequences.append(password[i:i+3])
                    
        return sequences
    
    def check_common_substitutions(self, password: str) -> bool:
        """Check for common character substitutions"""
        substitutions = {'@': 'a', '3': 'e', '1': 'i', '0': 'o', '$': 's', '7': 't'}
        
        # Replace substitutions and check if it becomes a common word
        cleaned = password.lower()
        for sub, orig in substitutions.items():
            cleaned = cleaned.replace(sub, orig)
            
        return any(word in cleaned for word in self.common_words)
    
    def calculate_score(self, password: str) -> Tuple[int, Dict]:
        """Calculate overall password strength score (0-100)"""
        if not password:
            return 0, {"errors": ["Password cannot be empty"]}
            
        score = 0
        feedback = {
            "strengths": [],
            "weaknesses": [],
            "suggestions": [],
            "entropy": 0,
            "crack_time": ""
        }
        
        # Calculate entropy
        entropy = self.calculate_entropy(password)
        feedback["entropy"] = round(entropy, 2)
        
        # Length scoring (0-25 points)
        length = len(password)
        if length >= 20:
            score += 25
            feedback["strengths"].append("Excellent length (20+ characters)")
        elif length >= 16:
            score += 20
            feedback["strengths"].append("Very good length (16+ characters)")
        elif length >= 12:
            score += 15
            feedback["strengths"].append("Good length (12+ characters)")
        elif length >= 8:
            score += 10
            feedback["strengths"].append("Adequate length (8+ characters)")
        else:
            feedback["weaknesses"].append("Password too short (less than 8 characters)")
            feedback["suggestions"].append("Use at least 8 characters, preferably 12+")
            
        # Character diversity scoring (0-25 points)
        char_types = 0
        if any(c.islower() for c in password):
            char_types += 1
        if any(c.isupper() for c in password):
            char_types += 1
        if any(c.isdigit() for c in password):
            char_types += 1
        if any(c in string.punctuation for c in password):
            char_types += 1
        if any(c.isspace() for c in password):
            char_types += 1
            
        score += char_types * 5
        if char_types >= 4:
            feedback["strengths"].append("Good character diversity")
        elif char_types <= 2:
            feedback["weaknesses"].append("Limited character types used")
            feedback["suggestions"].append("Include uppercase, lowercase, numbers, and symbols")
            
        # Pattern analysis (0-25 points deduction for weaknesses)
        pattern_deductions = 0
        
        # Common passwords check
        if self.check_common_passwords(password):
            pattern_deductions += 15
            feedback["weaknesses"].append("Password is commonly used")
            feedback["suggestions"].append("Choose a unique password not found in breach lists")
            
        # Keyboard patterns
        keyboard_patterns = self.check_keyboard_patterns(password)
        if keyboard_patterns:
            pattern_deductions += 10
            feedback["weaknesses"].append(f"Contains keyboard patterns: {', '.join(keyboard_patterns)}")
            feedback["suggestions"].append("Avoid keyboard patterns like 'qwerty' or '123'")
            
        # Repeated characters
        repeated = self.check_repeated_characters(password)
        if repeated:
            pattern_deductions += 5
            feedback["weaknesses"].append(f"Contains repeated sequences: {', '.join(repeated)}")
            feedback["suggestions"].append("Avoid repeating characters")
            
        # Sequential patterns
        sequences = self.check_sequential_patterns(password)
        if sequences:
            pattern_deductions += 5
            feedback["weaknesses"].append(f"Contains sequential patterns: {', '.join(sequences)}")
            feedback["suggestions"].append("Avoid sequential characters like 'abc' or '123'")
            
        # Common substitutions
        if self.check_common_substitutions(password):
            pattern_deductions += 5
            feedback["weaknesses"].append("Uses predictable character substitutions")
            feedback["suggestions"].append("Avoid simple substitutions like '@' for 'a'")
            
        score = max(0, score - pattern_deductions)
        
        # Entropy bonus (0-25 points)
        if entropy >= 80:
            score += 25
            feedback["strengths"].append("Excellent entropy (very unpredictable)")
        elif entropy >= 60:
            score += 20
            feedback["strengths"].append("High entropy (unpredictable)")
        elif entropy >= 40:
            score += 15
            feedback["strengths"].append("Good entropy")
        elif entropy >= 25:
            score += 10
        else:
            feedback["weaknesses"].append("Low entropy (predictable)")
            
        # Calculate crack time estimate
        feedback["crack_time"] = self.estimate_crack_time(entropy)
        
        return min(100, score), feedback
    
    def estimate_crack_time(self, entropy: float) -> str:
        """Estimate time to crack password based on entropy"""
        if entropy < 25:
            return "Less than a second"
        elif entropy < 35:
            return "Minutes to hours"
        elif entropy < 45:
            return "Days to weeks"
        elif entropy < 55:
            return "Months to years"
        elif entropy < 65:
            return "Decades"
        else:
            return "Centuries or more"
    
    def get_strength_label(self, score: int) -> str:
        """Convert score to strength label"""
        if score >= 90:
            return "Excellent"
        elif score >= 75:
            return "Strong"
        elif score >= 60:
            return "Good"
        elif score >= 40:
            return "Moderate" 
        elif score >= 20:
            return "Weak"
        else:
            return "Very Weak"

# Test the analyzer
analyzer = PasswordAnalyzer()

# Test with different passwords
test_passwords = [
    "123456",
    "Password123!",
    "CorrectHorseBatteryStaple",
    "Tr0ub4dor&3",
    "My$ecur3P@ssw0rd2025!",
    "qwerty123",
    "aA1!bB2@cC3#"
]

print("Password Strength Analysis Results:\n")
for password in test_passwords:
    score, feedback = analyzer.calculate_score(password)
    strength = analyzer.get_strength_label(score)
    
    print(f"Password: {password}")
    print(f"Score: {score}/100 ({strength})")
    print(f"Entropy: {feedback['entropy']} bits")
    print(f"Estimated crack time: {feedback['crack_time']}")
    print(f"Strengths: {'; '.join(feedback['strengths']) if feedback['strengths'] else 'None'}")
    print(f"Weaknesses: {'; '.join(feedback['weaknesses']) if feedback['weaknesses'] else 'None'}")
    print("-" * 50)