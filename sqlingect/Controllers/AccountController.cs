using System.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using sqlingect.Models;

namespace sqlingect.Controllers;

public class AccountController(
    IConfiguration configuration,
    IWebHostEnvironment env,
    ILogger<AccountController> logger) : Controller
{
    private const string DefaultRole = "User";

    private readonly string _connectionString = configuration.GetConnectionString("Default")
        ?? throw new InvalidOperationException("Connection string 'Default' is not configured.");

    [HttpGet]
    public IActionResult Login() => View(new LoginViewModel());

    // Used only to decide which demo image to show; it is NOT a security control.
    private static bool LooksLikeInjection(params string?[] inputs) =>
        inputs.Any(s => !string.IsNullOrEmpty(s) &&
                        (s.Contains('\'') || s.Contains("--") || s.Contains(';') || s.Contains("/*")));

    // ---------------------------------------------------------------
    // REGISTER: inserts the new user into BOTH tables in one transaction.
    //  - InsecureUsers: password stored as plaintext (bad practice, on purpose)
    //  - SecureUsers:   password stored as a salted hash (PasswordHasher)
    // Both INSERTs are parameterized, so registration itself is not injectable;
    // the difference shown here is how the password is stored.
    // The role is fixed server-side (never taken from the form).
    // ---------------------------------------------------------------
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Register(LoginViewModel model)
    {
        if (!env.IsDevelopment()) return NotFound();

        var username = (model.Register.Username ?? string.Empty).Trim();
        var password = model.Register.Password ?? string.Empty;

        var result = new RegisterResult { Success = false };

        if (username.Length is < 3 or > 100)
        {
            result.Message = "Username must be between 3 and 100 characters.";
            return RegisterView(model, result);
        }

        if (password.Length is < 4 or > 100)
        {
            result.Message = "Password must be between 4 and 100 characters.";
            return RegisterView(model, result);
        }

        var hash = new PasswordHasher<object>().HashPassword(new object(), password);

        try
        {
            await using var connection = new SqlConnection(_connectionString);
            await connection.OpenAsync();
            await using var tx = (SqlTransaction)await connection.BeginTransactionAsync();

            await using (var insecure = new SqlCommand(
                "INSERT INTO InsecureUsers (Username, Password, Role) VALUES (@u, @p, @r)",
                connection, tx))
            {
                insecure.Parameters.Add("@u", SqlDbType.NVarChar, 100).Value = username;
                insecure.Parameters.Add("@p", SqlDbType.NVarChar, 100).Value = password;
                insecure.Parameters.Add("@r", SqlDbType.NVarChar, 50).Value = DefaultRole;
                await insecure.ExecuteNonQueryAsync();
            }

            await using (var secure = new SqlCommand(
                "INSERT INTO SecureUsers (Username, PasswordHash, Role) VALUES (@u, @h, @r)",
                connection, tx))
            {
                secure.Parameters.Add("@u", SqlDbType.NVarChar, 100).Value = username;
                secure.Parameters.Add("@h", SqlDbType.NVarChar, 500).Value = hash;
                secure.Parameters.Add("@r", SqlDbType.NVarChar, 50).Value = DefaultRole;
                await secure.ExecuteNonQueryAsync();
            }

            await tx.CommitAsync();

            result.Success = true;
            result.Message = $"User '{username}' registered in both tables.";
            result.StoredInsecure = $"InsecureUsers -> Username = '{username}', Password = '{password}' (plaintext)";
            result.StoredSecure = $"SecureUsers -> Username = '{username}', PasswordHash = '{hash[..Math.Min(40, hash.Length)]}...' (salted hash)";
        }
        catch (SqlException ex) when (ex.Number is 2601 or 2627)
        {
            // unique index violation (SQL Server usernames are case-insensitive by default)
            result.Message = $"Username '{username}' is already taken.";
        }
        catch (SqlException ex)
        {
            logger.LogError(ex, "Registration failed due to a database error.");
            result.Message = "Registration failed due to a database error.";
        }

        return RegisterView(model, result);
    }

    private IActionResult RegisterView(LoginViewModel model, RegisterResult result)
    {
        model.RegisterResult = result;
        model.Register.Password = string.Empty;
        return View("Login", model);
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    // ❌ INSECURE: string concatenation, executed for real. Local demo only.
    public async Task<IActionResult> InsecureLogin(LoginViewModel model)
    {
        // الـ action الخطير ما يشتغل إلا في Development
        if (!env.IsDevelopment()) return NotFound();

        var username = model.Username ?? string.Empty;
        var password = model.Password ?? string.Empty;

        // الثغرة هنا: input اليوزر بيتحط مباشرة جوه نص الـ SQL
        var sql = $"SELECT Id, Username, Role FROM InsecureUsers WHERE Username = '{username}' AND Password = '{password}'";

        var result = new LoginResult
        {
            Mode = "Insecure",
            Success = false,
            Message = "Invalid credentials",
            ExecutedSql = sql,
            InjectionDetected = LooksLikeInjection(username, password)
        };

        try
        {
            await using var connection = new SqlConnection(_connectionString);
            await connection.OpenAsync();
            await using var command = new SqlCommand(sql, connection);

            await using var reader = await command.ExecuteReaderAsync();
            if (await reader.ReadAsync())   // أول صف بس، زي أي login عادي
            {
                var userOrd = reader.GetOrdinal("Username");
                var roleOrd = reader.GetOrdinal("Role");

                result.Success = true;
                result.Message = $"Welcome {(reader.IsDBNull(userOrd) ? "(unknown)" : reader.GetString(userOrd))}";
                result.Role = reader.IsDBNull(roleOrd) ? null : reader.GetString(roleOrd);
            }
        }
        catch (SqlException ex)
        {
            // مقصود: نعرض error الـ SQL Server الحقيقي (error-based injection)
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

        result.InjectionDetected = LooksLikeInjection(model.Username, model.Password);

        // ما نروح للـ DB لو الـ username فاضي
        if (string.IsNullOrWhiteSpace(model.Username))
        {
            result.Message = "Please enter a username.";
            model.Result = result;
            return View("Login", model);
        }

        try
        {
            await using var connection = new SqlConnection(_connectionString);
            await connection.OpenAsync();
            await using var command = new SqlCommand(sql, connection);
            command.Parameters.Add("@u", SqlDbType.NVarChar, 100).Value = model.Username;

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
        catch (SqlException ex)
        {
            // للمستخدم: رسالة عامة. للمطوّر: الخطأ الحقيقي في الـ log
            logger.LogError(ex, "Secure login failed due to a database error.");
        }

        model.Result = result;
        return View("Login", model);
    }
}