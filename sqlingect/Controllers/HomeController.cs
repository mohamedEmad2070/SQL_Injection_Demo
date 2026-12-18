using Microsoft.AspNetCore.Mvc;
using sqlingect.Models;
using System.Diagnostics;

namespace sqlingect.Controllers;

public class HomeController : Controller
{
    // The template home page is not part of the demo, send people to the login page
    public IActionResult Index() => RedirectToAction("Login", "Account");

    public IActionResult Privacy()
    {
        return View();
    }

    [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
    public IActionResult Error()
    {
        return View(new ErrorViewModel { RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier });
    }
}