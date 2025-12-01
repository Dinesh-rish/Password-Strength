// Password Strength Analyzer Application
class PasswordAnalyzer {
    constructor() {
        this.data = {
            common_passwords: ["123456", "123456789", "12345678", "password", "qwerty123", "qwerty1", "111111", "12345", "secret", "123123", "1234567890", "1234567", "000000", "qwerty", "abc123", "password1", "iloveyou", "11111111", "dragon", "monkey", "password123", "admin", "welcome", "guest", "login", "passw0rd", "letmein", "master", "shadow", "sunshine", "princess", "azerty", "trustno1", "football"],
            keyboard_patterns: ["qwerty", "asdf", "zxcv", "qaz", "wsx", "edc", "rfv", "tgb", "yhn", "ujm", "123", "234", "345", "456", "567", "678", "789", "890", "987", "876"],
            common_words: ["password", "admin", "user", "login", "welcome", "master", "root", "test", "guest", "demo", "temp", "super", "access", "secret", "private", "public"],
            character_sets: {
                lowercase: "abcdefghijklmnopqrstuvwxyz",
                uppercase: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                digits: "0123456789",
                special: "!@#$%^&*()_+-=[]{}|;:,.<>?~`"
            },
            substitutions: {"@": "a", "3": "e", "1": "i", "0": "o", "$": "s", "7": "t"}
        };
        
        this.debounceTimer = null;
        this.currentTab = 'analyzer';
        
        // Initialize immediately
        this.bindEvents();
        this.resetAnalysis();
    }

    bindEvents() {
        // Wait for DOM to be ready, then bind events
        const bindWhenReady = () => {
            // Tab switching
            const tabButtons = document.querySelectorAll('.tab-btn');
            if (tabButtons.length > 0) {
                tabButtons.forEach(btn => {
                    btn.onclick = (e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        const tabName = btn.getAttribute('data-tab');
                        this.showTab(tabName);
                    };
                });
            }

            // Password input analysis
            const passwordInput = document.getElementById('password-input');
            if (passwordInput) {
                passwordInput.oninput = (e) => {
                    clearTimeout(this.debounceTimer);
                    this.debounceTimer = setTimeout(() => {
                        this.analyzePassword(e.target.value);
                    }, 100);
                };
                
                // Also bind to keyup for immediate feedback
                passwordInput.onkeyup = (e) => {
                    clearTimeout(this.debounceTimer);
                    this.debounceTimer = setTimeout(() => {
                        this.analyzePassword(e.target.value);
                    }, 100);
                };
            }

            // Toggle password visibility
            const toggleBtn = document.querySelector('.toggle-password');
            if (toggleBtn) {
                toggleBtn.onclick = (e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    this.togglePasswordVisibility();
                };
            }

            // Generator controls
            const lengthSlider = document.getElementById('length-slider');
            if (lengthSlider) {
                lengthSlider.oninput = (e) => {
                    const display = document.getElementById('length-display');
                    if (display) {
                        display.textContent = e.target.value;
                    }
                };
            }

            // Generate password button
            const generateBtn = document.getElementById('generate-btn');
            if (generateBtn) {
                generateBtn.onclick = (e) => {
                    e.preventDefault();
                    this.generatePassword();
                };
            }

            // Copy button
            const copyBtn = document.getElementById('copy-btn');
            if (copyBtn) {
                copyBtn.onclick = (e) => {
                    e.preventDefault();
                    this.copyToClipboard();
                };
            }

            // Initialize UI
            this.showTab('analyzer');
        };

        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', bindWhenReady);
        } else {
            bindWhenReady();
        }
    }

    showTab(tabName) {
        this.currentTab = tabName;
        
        // Update tab buttons
        const tabButtons = document.querySelectorAll('.tab-btn');
        tabButtons.forEach(btn => {
            const btnTab = btn.getAttribute('data-tab');
            if (btnTab === tabName) {
                btn.classList.add('active');
                btn.setAttribute('aria-selected', 'true');
            } else {
                btn.classList.remove('active');
                btn.setAttribute('aria-selected', 'false');
            }
        });

        // Update tab panels - use only CSS classes, not inline styles
        const tabPanels = document.querySelectorAll('.tab-panel');
        tabPanels.forEach(panel => {
            const panelId = panel.getAttribute('id');
            if (panelId === `${tabName}-panel`) {
                panel.classList.add('active');
            } else {
                panel.classList.remove('active');
            }
        });
    }

    togglePasswordVisibility() {
        const passwordInput = document.getElementById('password-input');
        const toggleBtn = document.querySelector('.toggle-password');
        
        if (passwordInput && toggleBtn) {
            if (passwordInput.type === 'password') {
                passwordInput.type = 'text';
                toggleBtn.textContent = '🙈';
            } else {
                passwordInput.type = 'password';  
                toggleBtn.textContent = '👁️';
            }
        }
    }

    analyzePassword(password) {
        if (!password || password.length === 0) {
            this.resetAnalysis();
            return;
        }

        const analysis = this.calculateStrength(password);
        this.updateUI(analysis, password);
    }

    calculateStrength(password) {
        const analysis = {
            score: 0,
            entropy: 0,
            charsetSize: 0,
            length: password.length,
            charsets: {
                lowercase: /[a-z]/.test(password),
                uppercase: /[A-Z]/.test(password),
                digits: /[0-9]/.test(password),
                special: /[!@#$%^&*()_+\-=\[\]{}|;:,.<>?~`]/.test(password)
            },
            strengths: [],
            weaknesses: [],
            suggestions: [],
            level: 'very-weak',
            crackTime: 'Instant'
        };

        // Calculate character set size
        let charsetSize = 0;
        if (analysis.charsets.lowercase) charsetSize += 26;
        if (analysis.charsets.uppercase) charsetSize += 26;
        if (analysis.charsets.digits) charsetSize += 10;
        if (analysis.charsets.special) charsetSize += 32;
        
        analysis.charsetSize = charsetSize;

        // Calculate entropy
        if (charsetSize > 0) {
            analysis.entropy = Math.log2(Math.pow(charsetSize, password.length));
        }

        // Calculate score
        let score = 0;
        
        // Length scoring
        if (password.length >= 8) score += 20;
        if (password.length >= 12) score += 15;  
        if (password.length >= 16) score += 15;
        if (password.length >= 20) score += 10;

        // Character diversity
        const activeCharsets = Object.values(analysis.charsets).filter(Boolean).length;
        score += activeCharsets * 15;

        // Apply penalties for patterns
        score = this.applyPatternAnalysis(password, score, analysis);
        
        analysis.score = Math.max(0, Math.min(100, score));
        
        // Determine level
        if (analysis.score < 20) analysis.level = 'very-weak';
        else if (analysis.score < 40) analysis.level = 'weak';
        else if (analysis.score < 60) analysis.level = 'moderate';
        else if (analysis.score < 80) analysis.level = 'good';
        else if (analysis.score < 95) analysis.level = 'strong';
        else analysis.level = 'excellent';

        analysis.crackTime = this.calculateCrackTime(analysis.entropy);
        this.generateFeedback(password, analysis);

        return analysis;
    }

    applyPatternAnalysis(password, score, analysis) {
        const lower = password.toLowerCase();
        
        // Common passwords
        if (this.data.common_passwords.includes(lower)) {
            score -= 50;
            analysis.weaknesses.push('This is a commonly used password');
        }

        // Common words
        for (const word of this.data.common_words) {
            if (lower.includes(word)) {
                score -= 20;
                analysis.weaknesses.push(`Contains common word: "${word}"`);
                break;
            }
        }

        // Keyboard patterns
        for (const pattern of this.data.keyboard_patterns) {
            if (lower.includes(pattern)) {
                score -= 15;
                analysis.weaknesses.push(`Contains keyboard pattern: "${pattern}"`);
            }
        }

        // Sequential characters
        if (this.hasSequentialChars(password)) {
            score -= 15;
            analysis.weaknesses.push('Contains sequential characters');
        }

        // Repeated characters  
        if (this.hasRepeatedChars(password)) {
            score -= 10;
            analysis.weaknesses.push('Contains repeated character patterns');
        }

        return score;
    }

    hasSequentialChars(password) {
        const sequences = ['123', '234', '345', '456', '567', '678', '789', '890', 'abc', 'bcd', 'cde'];
        const lower = password.toLowerCase();
        return sequences.some(seq => lower.includes(seq));
    }

    hasRepeatedChars(password) {
        return /(.)\1{2,}/.test(password);
    }

    generateFeedback(password, analysis) {
        analysis.strengths = [];
        analysis.weaknesses = analysis.weaknesses || [];
        analysis.suggestions = [];

        // Strengths
        if (password.length >= 12) {
            analysis.strengths.push('Good length (12+ characters)');
        }
        if (password.length >= 16) {
            analysis.strengths.push('Excellent length (16+ characters)');
        }
        
        const activeCharsets = Object.values(analysis.charsets).filter(Boolean).length;
        if (activeCharsets >= 3) {
            analysis.strengths.push('Uses multiple character types');
        }
        if (activeCharsets === 4) {
            analysis.strengths.push('Uses all character types');
        }
        
        if (analysis.entropy > 50) {
            analysis.strengths.push('High entropy (randomness)');
        }

        // Suggestions
        if (password.length < 12) {
            analysis.suggestions.push('Increase length to at least 12 characters');
        }
        if (!analysis.charsets.lowercase) {
            analysis.suggestions.push('Add lowercase letters');
        }
        if (!analysis.charsets.uppercase) {
            analysis.suggestions.push('Add uppercase letters');
        }
        if (!analysis.charsets.digits) {
            analysis.suggestions.push('Add numbers');
        }
        if (!analysis.charsets.special) {
            analysis.suggestions.push('Add special characters');
        }
    }

    calculateCrackTime(entropy) {
        if (entropy <= 0) return 'Instant';
        
        const guessesPerSecond = 1e9;
        const totalGuesses = Math.pow(2, entropy) / 2;
        const seconds = totalGuesses / guessesPerSecond;
        
        if (seconds < 1) return 'Instant';
        if (seconds < 60) return `${Math.round(seconds)} seconds`;
        if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`;  
        if (seconds < 86400) return `${Math.round(seconds / 3600)} hours`;
        if (seconds < 2592000) return `${Math.round(seconds / 86400)} days`;
        if (seconds < 31536000) return `${Math.round(seconds / 2592000)} months`;
        
        return `${Math.round(seconds / 31536000)} years`;
    }

    updateUI(analysis, password) {
        // Strength meter
        const strengthBar = document.getElementById('strength-bar');
        if (strengthBar) {
            strengthBar.style.width = `${analysis.score}%`;
            strengthBar.className = `strength-bar ${analysis.level}`;
        }
        
        const strengthText = document.getElementById('strength-text');
        if (strengthText) {
            strengthText.textContent = this.getStrengthLabel(analysis.level);
        }
        
        const strengthScore = document.getElementById('strength-score');
        if (strengthScore) {
            strengthScore.textContent = `${Math.round(analysis.score)}%`;
        }
        
        // Metrics
        this.updateElement('entropy-value', `${Math.round(analysis.entropy)} bits`);
        this.updateElement('crack-time', analysis.crackTime);
        this.updateElement('charset-count', analysis.charsetSize);
        this.updateElement('password-length', password.length);
        
        // Character badges
        this.updateBadge('lowercase-badge', analysis.charsets.lowercase);
        this.updateBadge('uppercase-badge', analysis.charsets.uppercase);
        this.updateBadge('digits-badge', analysis.charsets.digits);
        this.updateBadge('special-badge', analysis.charsets.special);
        
        // Feedback lists
        this.updateFeedbackList('strengths-list', analysis.strengths);
        this.updateFeedbackList('weaknesses-list', analysis.weaknesses);
        this.updateFeedbackList('suggestions-list', analysis.suggestions);
    }

    updateElement(id, value) {
        const element = document.getElementById(id);
        if (element) {
            element.textContent = value;
        }
    }

    updateBadge(id, active) {
        const badge = document.getElementById(id);
        if (badge) {
            if (active) {
                badge.classList.add('active');
            } else {
                badge.classList.remove('active');
            }
        }
    }

    updateFeedbackList(listId, items) {
        const list = document.getElementById(listId);
        if (!list) return;
        
        list.innerHTML = '';
        
        if (!items || items.length === 0) {
            const li = document.createElement('li');
            li.style.fontStyle = 'italic';
            li.style.opacity = '0.6';
            
            if (listId.includes('strengths')) {
                li.textContent = 'No strengths identified';
            } else if (listId.includes('weaknesses')) {
                li.textContent = 'No major weaknesses found';
            } else {
                li.textContent = 'No suggestions available';
            }
            list.appendChild(li);
            return;
        }
        
        items.forEach(item => {
            const li = document.createElement('li');
            li.textContent = item;
            list.appendChild(li);
        });
    }

    getStrengthLabel(level) {
        const labels = {
            'very-weak': 'Very Weak',
            'weak': 'Weak', 
            'moderate': 'Moderate',
            'good': 'Good',
            'strong': 'Strong',
            'excellent': 'Excellent'
        };
        return labels[level] || 'Unknown';
    }

    resetAnalysis() {
        this.updateElement('strength-text', 'No password entered');
        this.updateElement('strength-score', '0%');
        this.updateElement('entropy-value', '0 bits');
        this.updateElement('crack-time', 'Instant');
        this.updateElement('charset-count', '0');
        this.updateElement('password-length', '0');
        
        const strengthBar = document.getElementById('strength-bar');
        if (strengthBar) {
            strengthBar.style.width = '0%';
            strengthBar.className = 'strength-bar';
        }
        
        // Reset badges
        ['lowercase-badge', 'uppercase-badge', 'digits-badge', 'special-badge'].forEach(id => {
            this.updateBadge(id, false);
        });
        
        // Reset feedback
        this.updateFeedbackList('strengths-list', []);
        this.updateFeedbackList('weaknesses-list', []);
        this.updateFeedbackList('suggestions-list', []);
    }

    generatePassword() {
        const length = parseInt(document.getElementById('length-slider')?.value || 12);
        
        let charset = '';
        if (document.getElementById('include-lowercase')?.checked) charset += this.data.character_sets.lowercase;
        if (document.getElementById('include-uppercase')?.checked) charset += this.data.character_sets.uppercase;
        if (document.getElementById('include-digits')?.checked) charset += this.data.character_sets.digits;
        if (document.getElementById('include-special')?.checked) charset += this.data.character_sets.special;
        
        if (!charset) {
            alert('Please select at least one character type');
            return;
        }
        
        if (document.getElementById('exclude-similar')?.checked) {
            charset = charset.replace(/[0O1lI]/g, '');
        }
        
        if (document.getElementById('exclude-ambiguous')?.checked) {
            charset = charset.replace(/[{}[\]()]/g, '');
        }
        
        let password = '';
        for (let i = 0; i < length; i++) {
            password += charset.charAt(Math.floor(Math.random() * charset.length));
        }
        
        const container = document.getElementById('generated-container');
        const input = document.getElementById('generated-password');
        const analysis = document.getElementById('generated-analysis');
        
        if (container && input) {
            input.value = password;
            container.style.display = 'block';
            
            if (analysis) {
                const passwordAnalysis = this.calculateStrength(password);
                analysis.innerHTML = `
                    <strong>Strength:</strong> ${this.getStrengthLabel(passwordAnalysis.level)} (${Math.round(passwordAnalysis.score)}%) | 
                    <strong>Entropy:</strong> ${Math.round(passwordAnalysis.entropy)} bits | 
                    <strong>Crack Time:</strong> ${passwordAnalysis.crackTime}
                `;
            }
        }
    }

    copyToClipboard() {
        const input = document.getElementById('generated-password');
        const button = document.getElementById('copy-btn');
        
        if (input && button) {
            input.select();
            document.execCommand('copy');
            
            const originalText = button.textContent;
            button.textContent = '✅ Copied!';
            setTimeout(() => {
                button.textContent = originalText;
            }, 2000);
        }
    }
}

// Initialize the application
new PasswordAnalyzer();