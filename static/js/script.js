/**
 * PassGuard - Secure Password Generator Frontend Handler
 */

document.addEventListener("DOMContentLoaded", () => {
    // -------------------------------------------------------------
    // 1. THEME MANAGEMENT (DARK / LIGHT MODE)
    // -------------------------------------------------------------
    const themeToggleBtn = document.getElementById("theme-toggle");
    const htmlElement = document.documentElement;
    const sunIcon = themeToggleBtn.querySelector(".sun-icon");
    const moonIcon = themeToggleBtn.querySelector(".moon-icon");

    // Retrieve saved theme preference, defaulting to 'dark'
    const savedTheme = localStorage.getItem("theme") || "dark";
    setTheme(savedTheme);

    themeToggleBtn.addEventListener("click", () => {
        const currentTheme = htmlElement.getAttribute("data-theme");
        const newTheme = currentTheme === "dark" ? "light" : "dark";
        setTheme(newTheme);
    });

    function setTheme(theme) {
        htmlElement.setAttribute("data-theme", theme);
        htmlElement.setAttribute("data-bs-theme", theme);
        localStorage.setItem("theme", theme);

        if (theme === "light") {
            sunIcon.classList.remove("d-none");
            moonIcon.classList.add("d-none");
        } else {
            sunIcon.classList.add("d-none");
            moonIcon.classList.remove("d-none");
        }
    }

    // -------------------------------------------------------------
    // 2. PASSWORD LENGTH SLIDER HANDLER
    // -------------------------------------------------------------
    const lengthSlider = document.getElementById("length-slider");
    const lengthDisplay = document.getElementById("length-display");

    if (lengthSlider && lengthDisplay) {
        lengthSlider.addEventListener("input", (e) => {
            lengthDisplay.textContent = e.target.value;
        });
    }

    // -------------------------------------------------------------
    // 3. GENERATION API VIA AJAX & FORM SUBMIT
    // -------------------------------------------------------------
    const form = document.getElementById("generator-form");
    const btnGenerate = document.getElementById("btn-generate");
    const usernameInput = document.getElementById("username");
    const usernameError = document.getElementById("username-error");
    const resultContainer = document.getElementById("result-container");
    const passwordOutput = document.getElementById("password-output");
    const entropyScore = document.getElementById("entropy-score");
    const strengthLabel = document.getElementById("strength-label");
    const strengthProgressBar = document.getElementById("strength-progress-bar");

    if (form) {
        form.addEventListener("submit", async (e) => {
            e.preventDefault();

            // 1. Clear previous errors and reset state
            usernameInput.classList.remove("is-invalid");
            usernameError.classList.add("d-none");
            usernameError.textContent = "";

            // 2. Extract CSRF token from the meta tag
            const csrfTokenElement = document.querySelector('meta[name="csrf-token"]');
            if (!csrfTokenElement) {
                showToast("Security error: CSRF token missing. Please refresh.", true);
                return;
            }
            const csrfToken = csrfTokenElement.getAttribute("content");

            // 3. Set loading state
            btnGenerate.disabled = true;
            btnGenerate.querySelector(".spinner-border").classList.remove("d-none");
            btnGenerate.querySelector(".btn-text").innerHTML = "Analyzing Entropy & Generating...";

            // 4. Build request payload
            const honeypotInput = form.querySelector('input[name="website_url"]');
            const payload = {
                username: usernameInput.value,
                length: parseInt(lengthSlider.value),
                website_url: honeypotInput ? honeypotInput.value : "",
                csrf_token: csrfToken  // Include for Flask-WTF validation
            };

            try {
                // 5. Send POST request to endpoint
                const response = await fetch("/generate", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/x-www-form-urlencoded",
                        "X-CSRFToken": csrfToken
                    },
                    body: new URLSearchParams(payload)
                });

                if (response.status === 401) {
                    showToast("Session expired. Redirecting to sign in...", true);
                    setTimeout(() => { window.location.href = "/login"; }, 800);
                    return;
                }

                const data = await response.json();

                // 6. Handle HTTP response status
                if (response.ok && data.success) {
                    // Populate outputs
                    passwordOutput.value = data.password;
                    passwordOutput.type = "password"; // Reset visibility to secure
                    document.querySelector("#btn-toggle-visibility i").className = "bi bi-eye-slash-fill";
                    entropyScore.textContent = data.entropy;

                    // Update strength meter UI
                    updateStrengthMeter(data.strength);

                    // Reveal password card
                    resultContainer.classList.remove("d-none");
                    resultContainer.classList.add("fade-in");

                    // Trigger Success notification toast
                    showToast("Password Generated and Stored Successfully!");
                } else {
                    // Handle validation errors or server errors
                    if (data.errors && data.errors.username) {
                        usernameInput.classList.add("is-invalid");
                        usernameError.textContent = data.errors.username;
                        usernameError.classList.remove("d-none");
                    } else if (data.errors && data.errors.length) {
                        showToast(`Validation error: ${data.errors.length}`, true);
                    } else {
                        showToast(data.error || "An unexpected system error occurred.", true);
                    }
                }
            } catch (err) {
                console.error("AJAX Error:", err);
                showToast("Error: " + (err.message || err), true);
            } finally {
                // 7. Reset loading state
                btnGenerate.disabled = false;
                btnGenerate.querySelector(".spinner-border").classList.add("d-none");
                btnGenerate.querySelector(".btn-text").innerHTML = '<i class="bi bi-cpu-fill me-2"></i>Generate Password';
            }
        });
    }

    // Helper function to update strength meter progress bar
    function updateStrengthMeter(strength) {
        // Reset classes
        strengthProgressBar.className = "progress-bar";
        strengthLabel.className = "badge uppercase";

        let pct = 0;
        let colorClass = "";
        let textClasses = [];

        switch (strength) {
            case "Weak":
                pct = 25;
                colorClass = "strength-weak";
                textClasses = ["bg-danger"];
                break;
            case "Medium":
                pct = 50;
                colorClass = "strength-medium";
                textClasses = ["bg-warning", "text-dark"];
                break;
            case "Strong":
                pct = 75;
                colorClass = "strength-strong";
                textClasses = ["bg-success"];
                break;
            case "Very Strong":
                pct = 100;
                colorClass = "strength-very-strong";
                textClasses = ["bg-info", "text-dark"];
                break;
        }

        strengthProgressBar.style.width = `${pct}%`;
        strengthProgressBar.classList.add(colorClass);
        strengthLabel.textContent = strength;
        strengthLabel.classList.add(...textClasses);
    }

    // -------------------------------------------------------------
    // 4. MAIN GENERATOR INTERACTION: COPY & VISIBILITY
    // -------------------------------------------------------------
    const btnCopy = document.getElementById("btn-copy");
    const btnToggleVis = document.getElementById("btn-toggle-visibility");

    if (btnCopy) {
        btnCopy.addEventListener("click", () => {
            const pwd = passwordOutput.value;
            if (!pwd) return;

            navigator.clipboard.writeText(pwd)
                .then(() => {
                    showToast("Copied Successfully!");
                })
                .catch(err => {
                    console.error("Copy failed", err);
                    showToast("Clipboard copy failed.", true);
                });
        });
    }

    if (btnToggleVis) {
        btnToggleVis.addEventListener("click", () => {
            const icon = btnToggleVis.querySelector("i");
            if (passwordOutput.type === "password") {
                passwordOutput.type = "text";
                icon.className = "bi bi-eye-fill";
            } else {
                passwordOutput.type = "password";
                icon.className = "bi bi-eye-slash-fill";
            }
        });
    }

    // CSP-safe delegated handlers for history table actions
    document.querySelectorAll(".btn-table-reveal").forEach((btn) => {
        btn.addEventListener("click", () => toggleTablePassword(btn));
    });

    document.querySelectorAll(".btn-table-copy").forEach((btn) => {
        btn.addEventListener("click", () => {
            const group = btn.closest(".table-password-group");
            const input = group ? group.querySelector(".table-password-input") : null;
            if (input) {
                copyTablePassword(btn, input.value);
            }
        });
    });

    document.querySelectorAll(".delete-record-form").forEach((delForm) => {
        delForm.addEventListener("submit", (e) => {
            if (!window.confirm("Are you sure you want to delete this log entry?")) {
                e.preventDefault();
            }
        });
    });
});

// -------------------------------------------------------------
// 5. GLOBAL UTILITY FUNCTIONS (TOASTS & TABLE PASSWORD ACTIONS)
// -------------------------------------------------------------
function showToast(message, isError = false) {
    const toastEl = document.getElementById("copy-toast");
    const toastMsgEl = document.getElementById("toast-message");
    const toastBodyEl = toastEl.querySelector(".toast-body");
    const icon = toastBodyEl.querySelector("i");

    toastMsgEl.textContent = message;
    
    // Adjust colors based on error states
    if (isError) {
        icon.className = "bi bi-exclamation-octagon-fill text-danger fs-5 me-2";
    } else {
        icon.className = "bi bi-check-circle-fill text-success fs-5 me-2";
    }

    const toast = new bootstrap.Toast(toastEl, { delay: 3000 });
    toast.show();
}

/**
 * Toggles visibility of passwords inside history logs table
 */
function toggleTablePassword(button) {
    const group = button.closest(".table-password-group");
    const input = group.querySelector(".table-password-input");
    const icon = button.querySelector("i");

    if (input.type === "password") {
        input.type = "text";
        icon.className = "bi bi-eye-fill";
    } else {
        input.type = "password";
        icon.className = "bi bi-eye-slash-fill";
    }
}

/**
 * Single-click copying for passwords in tables
 */
function copyTablePassword(button, password) {
    navigator.clipboard.writeText(password)
        .then(() => {
            showToast("Copied Successfully!");
            const icon = button.querySelector("i");
            // Micro-animation: Swap icon temporarily
            icon.className = "bi bi-clipboard-check text-success";
            setTimeout(() => {
                icon.className = "bi bi-clipboard";
            }, 2000);
        })
        .catch(err => {
            console.error("Copy failed", err);
            showToast("Copying failed.", true);
        });
}
