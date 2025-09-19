# Hardening Checklist to Defend Against Keyloggers (Overview)

## 1. System hardening (Windows / macOS / Linux)
- Keep OS and applications up to date with security patches.
- Use endpoint protection / EDR and enable real-time scanning.
- Disable or restrict unknown startup entries and services.
- Use least privilege: avoid running day-to-day accounts as admin/root.

## 2. Application-level defenses
- Use secure input APIs where possible (secure input fields, avoid custom keyboard handling).
- Implement input sanitization and avoid logging raw input.
- For sensitive apps, consider using OS-provided secure desktop or secure attention sequence (e.g., Ctrl+Alt+Del on Windows).

## 3. Detecting presence and behavior
- Monitor processes and loaded modules for suspicious names or unusual parent-child relationships.
- Watch for global keyboard hooks and DLL injection patterns (via EDR hooks).
- Monitor for processes reading from low-level input APIs or creating background windows with no UIs.
- Check common autorun locations (Startup folder, registry Run keys, cron jobs, systemd services).

## 4. Operational measures
- Use multi-factor authentication (MFA) so captured keystrokes are less useful.
- Use password managers and avoid typing long passwords manually.
- Train users on phishing and suspicious attachments — many keyloggers are delivered via social engineering.

## 5. Lab testing safely
- When testing detection, use isolated VMs or containers with no production data.
- Use benign simulated tools (e.g., a harmless script that writes to a log file) instead of real keyloggers.
