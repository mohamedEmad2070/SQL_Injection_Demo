using System.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.SqlClient;

namespace sqlingect.Data;

/// <summary>
/// Creates the demo database, the two user tables and a few seed users.
/// Safe to run on every startup (everything is idempotent). Development only.
/// </summary>
public static class DbInitializer
{
    public static async Task InitializeAsync(string connectionString, ILogger logger)
    {
        var builder = new SqlConnectionStringBuilder(connectionString);
        var dbName = builder.InitialCatalog;
        if (string.IsNullOrWhiteSpace(dbName))
            throw new InvalidOperationException("The connection string must specify a Database.");

        // 1) Create the database itself (connect to master first)
        builder.InitialCatalog = "master";
        await using (var master = new SqlConnection(builder.ConnectionString))
        {
            await master.OpenAsync();
            await using var cmd = master.CreateCommand();
            cmd.CommandText = """
                IF DB_ID(@db) IS NULL
                BEGIN
                    DECLARE @sql NVARCHAR(400) = N'CREATE DATABASE ' + QUOTENAME(@db);
                    EXEC (@sql);
                END
                """;
            cmd.Parameters.Add("@db", SqlDbType.NVarChar, 128).Value = dbName;
            await cmd.ExecuteNonQueryAsync();
        }

        // 2) Tables + unique indexes
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        string[] ddl =
        [
            """
            IF OBJECT_ID(N'dbo.InsecureUsers', N'U') IS NULL
            CREATE TABLE dbo.InsecureUsers (
                Id       INT IDENTITY(1,1) PRIMARY KEY,
                Username NVARCHAR(100) NOT NULL,
                Password NVARCHAR(100) NOT NULL,   -- plaintext on purpose (demo)
                Role     NVARCHAR(50)  NOT NULL
            );
            """,
            """
            IF OBJECT_ID(N'dbo.SecureUsers', N'U') IS NULL
            CREATE TABLE dbo.SecureUsers (
                Id           INT IDENTITY(1,1) PRIMARY KEY,
                Username     NVARCHAR(100) NOT NULL,
                PasswordHash NVARCHAR(500) NOT NULL,
                Role         NVARCHAR(50)  NOT NULL
            );
            """,
            """
            IF NOT EXISTS (SELECT 1 FROM sys.indexes
                           WHERE name = N'UX_InsecureUsers_Username'
                             AND object_id = OBJECT_ID(N'dbo.InsecureUsers'))
                CREATE UNIQUE INDEX UX_InsecureUsers_Username ON dbo.InsecureUsers (Username);
            """,
            """
            IF NOT EXISTS (SELECT 1 FROM sys.indexes
                           WHERE name = N'UX_SecureUsers_Username'
                             AND object_id = OBJECT_ID(N'dbo.SecureUsers'))
                CREATE UNIQUE INDEX UX_SecureUsers_Username ON dbo.SecureUsers (Username);
            """
        ];

        foreach (var statement in ddl)
        {
            await using var cmd = new SqlCommand(statement, connection);
            await cmd.ExecuteNonQueryAsync();
        }

        // 3) Seed users (same credentials in both tables)
        var hasher = new PasswordHasher<object>();
        (string Username, string Password, string Role)[] seed =
        [
            ("admin", "Admin@123", "Admin"),
            ("user", "User@123", "User")
        ];

        foreach (var (username, password, role) in seed)
        {
            await using (var cmd = new SqlCommand("""
                IF NOT EXISTS (SELECT 1 FROM dbo.InsecureUsers WHERE Username = @u)
                    INSERT INTO dbo.InsecureUsers (Username, Password, Role) VALUES (@u, @p, @r);
                """, connection))
            {
                cmd.Parameters.Add("@u", SqlDbType.NVarChar, 100).Value = username;
                cmd.Parameters.Add("@p", SqlDbType.NVarChar, 100).Value = password;
                cmd.Parameters.Add("@r", SqlDbType.NVarChar, 50).Value = role;
                await cmd.ExecuteNonQueryAsync();
            }

            await using (var cmd = new SqlCommand("""
                IF NOT EXISTS (SELECT 1 FROM dbo.SecureUsers WHERE Username = @u)
                    INSERT INTO dbo.SecureUsers (Username, PasswordHash, Role) VALUES (@u, @h, @r);
                """, connection))
            {
                cmd.Parameters.Add("@u", SqlDbType.NVarChar, 100).Value = username;
                cmd.Parameters.Add("@h", SqlDbType.NVarChar, 500).Value = hasher.HashPassword(new object(), password);
                cmd.Parameters.Add("@r", SqlDbType.NVarChar, 50).Value = role;
                await cmd.ExecuteNonQueryAsync();
            }
        }

        logger.LogInformation("Database '{Db}' is ready (tables created, seed users: admin / user).", dbName);
    }
}