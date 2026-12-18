namespace sqlingect.Models;

public class LoginViewModel
{
    public string Username { get; set; } = string.Empty;

    public string Password { get; set; } = string.Empty;

    public LoginResult? Result { get; set; }

    // Register form fields are posted as Register.Username / Register.Password
    public RegisterViewModel Register { get; set; } = new();

    public RegisterResult? RegisterResult { get; set; }
}

public class RegisterViewModel
{
    public string Username { get; set; } = string.Empty;

    public string Password { get; set; } = string.Empty;
}

public class LoginResult
{
    public string Mode { get; set; } = string.Empty;

    public bool Success { get; set; }

    public string Message { get; set; } = string.Empty;

    public string? Role { get; set; }

    public string ExecutedSql { get; set; } = string.Empty;

    // True when the submitted username/password contain SQL-injection characters
    public bool InjectionDetected { get; set; }
}

public class RegisterResult
{
    public bool Success { get; set; }

    public string Message { get; set; } = string.Empty;

    // What was actually stored in each table (shown to compare plaintext vs hash)
    public string? StoredInsecure { get; set; }

    public string? StoredSecure { get; set; }
}