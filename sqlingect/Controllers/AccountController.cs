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
    // ❌ INSECURE: string concatenation, executed for real. Local demo only.
    public async Task<IActionResult> InsecureLogin(LoginViewModel model)
    {
        var username = model.Username ?? string.Empty;
        var password = model.Password ?? string.Empty;

        // الثغرة هنا: input اليوزر بيتحط مباشرة جوه نص الـ SQL
        var sql = $"SELECT Id, Username, Role FROM InsecureUsers WHERE Username = '{username}' AND Password = '{password}'";

        var result = new LoginResult
        {
            Mode = "Insecure",
            Success = false,
            Message = "Invalid credentials",
            ExecutedSql = sql
        };

        try
        {
            await using var connection = new SqlConnection(_connectionString);
            await connection.OpenAsync();
            await using var command = new SqlCommand(sql, connection);

            await using var reader = await command.ExecuteReaderAsync();
            if (await reader.ReadAsync())   // أول صف بس، زي أي login عادي
            {
                result.Success = true;
                result.Message = $"Welcome {reader.GetString(reader.GetOrdinal("Username"))}";
                result.Role = reader.GetString(reader.GetOrdinal("Role"));
            }
        }
        catch (SqlException ex)
        {
            // الـ error الحقيقي من SQL Server (error-based injection)
            result.Message = ex.Message;
        }

        model.Result = result;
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
