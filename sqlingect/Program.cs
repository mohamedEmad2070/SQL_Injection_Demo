using sqlingect.Data;

namespace sqlingect;

public class Program
{
    public static async Task Main(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);

        
        builder.Services.AddControllersWithViews();

        var app = builder.Build();

       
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