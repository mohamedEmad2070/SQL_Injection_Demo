using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using sqlingect.Models;

namespace sqlingect.Controllers;

public class AccountController(IConfiguration configuration) : Controller
{
    private readonly string _connectionString = configuration.GetConnectionString("Default")
        ?? throw new InvalidOperationException("Connection string 'Default' is not configured.");

    [HttpGet]
    public IActionResult Login()
    {
        return View(new LoginViewModel());
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    // ❌ INSECURE (educational simulation only; concatenated SQL is not executed)
    public async Task<IActionResult> InsecureLogin(LoginViewModel model)
    {
        var username = model.Username ?? string.Empty;
        var password = model.Password ?? string.Empty;
        var displayedSql = $"SELECT Id, Username, Role FROM InsecureUsers WHERE Username = '{username}' AND Password = '{password}'";

        if (username == "admin' --" || username == "' OR '1'='1' --")
        {
            model.Result = new LoginResult
            {
                Mode = "Insecure",
                Success = true,
                Message = "Welcome admin. This curated bypass result is simulated; no injected SQL was executed.",
                Role = "Admin",
                ExecutedSql = $"Illustrative concatenated SQL (not executed):\n{displayedSql}\n\nNo database query was executed for this curated simulation."
            };
            return View("Login", model);
        }

        if (username == "admin'")
        {
            model.Result = new LoginResult
            {
                Mode = "Insecure",
                Success = false,
                Message = "Simulated SQL syntax error near the supplied quote (no SQL Server error was accessed).",
                ExecutedSql = $"Illustrative concatenated SQL (not executed):\n{displayedSql}\n\nThe quote-error outcome is simulated; no database query was executed."
            };
            return View("Login", model);
        }

        const string safeLookupSql = "SELECT Id, Username, Role FROM InsecureUsers WHERE Username = @u AND Password = @p";
        try
        {
            await using var connection = new SqlConnection(_connectionString);
            await connection.OpenAsync();
            await using var command = new SqlCommand(safeLookupSql, connection);
            command.Parameters.AddWithValue("@u", username);
            command.Parameters.AddWithValue("@p", password);

            await using var reader = await command.ExecuteReaderAsync();
            var success = await reader.ReadAsync();
            var foundUsername = success ? reader.GetString(reader.GetOrdinal("Username")) : null;
            var role = success ? reader.GetString(reader.GetOrdinal("Role")) : null;

            model.Result = new LoginResult
            {
                Mode = "Insecure",
                Success = success,
                Message = success ? $"Welcome {foundUsername}" : "Invalid credentials",
                Role = role,
                ExecutedSql = $"Illustrative concatenated SQL (not executed):\n{displayedSql}\n\nSafe simulation query executed:\n{safeLookupSql}\n(@u and @p were sent as parameters.)"
            };
        }
        catch (SqlException ex)
        {
            model.Result = new LoginResult
            {
                Mode = "Insecure",
                Success = false,
                Message = ex.Message,
                ExecutedSql = $"Illustrative concatenated SQL (not executed):\n{displayedSql}\n\nSafe simulation query attempted:\n{safeLookupSql}"
            };
        }

        return View("Login", model);
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    // ✅ SECURE
    public async Task<IActionResult> SecureLogin(LoginViewModel model)
    {
        const string sql = "SELECT Username, PasswordHash, Role FROM SecureUsers WHERE Username = @u";
        var result = new LoginResult
        {
            Mode = "Secure",
            Success = false,
            Message = "Invalid credentials",
            ExecutedSql = $"{sql}\n-- @u is sent separately as a parameter; the value is not part of the SQL text."
        };

        try
        {
            await using var connection = new SqlConnection(_connectionString);
            await connection.OpenAsync();
            await using var command = new SqlCommand(sql, connection);
            command.Parameters.AddWithValue("@u", model.Username ?? string.Empty);

            await using var reader = await command.ExecuteReaderAsync();
            if (await reader.ReadAsync())
            {
                var storedUsername = reader.GetString(reader.GetOrdinal("Username"));
                var passwordHash = reader.GetString(reader.GetOrdinal("PasswordHash"));
                var role = reader.GetString(reader.GetOrdinal("Role"));
                var verifier = new PasswordHasher<object>();
                var verification = verifier.VerifyHashedPassword(new object(), passwordHash, model.Password ?? string.Empty);

                if (verification != PasswordVerificationResult.Failed)
                {
                    result.Success = true;
                    result.Message = $"Welcome {storedUsername}";
                    result.Role = role;
                }
            }
        }
        catch (SqlException)
        {
            result.Success = false;
            result.Message = "Invalid credentials";
            result.Role = null;
        }

        model.Result = result;
        return View("Login", model);
    }
}
