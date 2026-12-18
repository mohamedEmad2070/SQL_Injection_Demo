namespace sqlingect.Models;

public class LoginViewModel
{
    public string Username { get; set; } = string.Empty;

    public string Password { get; set; } = string.Empty;

    public LoginResult? Result { get; set; }
}

public class LoginResult
{
    public string Mode { get; set; } = string.Empty;

    public bool Success { get; set; }

    public string Message { get; set; } = string.Empty;

    public string? Role { get; set; }

    public string ExecutedSql { get; set; } = string.Empty;
}
