using sqlingect.Data;

namespace sqlingect;

public class Program
{
    public static async Task Main(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);

        // Add services to the container.
        builder.Services.AddControllersWithViews();

        var app = builder.Build();

        // Create the demo database, tables and seed users (Development only,
        // because the insecure table/login must never exist on a real server).
        if (app.Environment.IsDevelopment())
        {
            var connectionString = app.Configuration.GetConnectionString("Default")
                ?? throw new InvalidOperationException("Connection string 'Default' is not configured.");
            var logger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("DbInitializer");
            await DbInitializer.InitializeAsync(connectionString, logger);
        }

        // Configure the HTTP request pipeline.
        if (!app.Environment.IsDevelopment())
        {
            app.UseExceptionHandler("/Home/Error");
            // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
            app.UseHsts();
        }

        app.UseHttpsRedirection();
        app.UseRouting();

        app.UseAuthorization();

        app.MapStaticAssets();
        app.MapControllerRoute(
            name: "default",
            pattern: "{controller=Account}/{action=Login}/{id?}")
            .WithStaticAssets();

        await app.RunAsync();
    }
}