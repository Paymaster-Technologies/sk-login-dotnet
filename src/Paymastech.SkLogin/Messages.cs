namespace Paymastech.SkLogin;

/// <summary>Languages of human-facing messages, same as in the app.</summary>
public enum Lang
{
    En,
    Ru,
}

/// <summary>
/// Messages the server shows to a person: the access refusal (displayed by the
/// Secret Keeper app on behalf of the service and by the browser popup) and the
/// request context labels. The service can override any message via options.
/// </summary>
public sealed record Messages
{
    /// <summary>The address is proven but there is no access. One message for all reasons.</summary>
    public required string AccessDenied { get; init; }
    /// <summary>Data request: the app sent a record of another kind than the QR asked for, or values that are not a record.</summary>
    public required string KindMismatch { get; init; }
    /// <summary>Saving to the vault: the request is bound to the profile signed in on the site, another one scanned the code.</summary>
    public required string SaveOtherProfile { get; init; }
    /// <summary>Saving to the vault: the person pressed "Decline" on the page while the app was waiting.</summary>
    public required string SaveDeclined { get; init; }
    public required string From { get; init; }
    public required string Ip { get; init; }
    public required string Browser { get; init; }
    public required string UnknownBrowser { get; init; }

    public static readonly Messages Ru = new()
    {
        AccessDenied = "Вход подтверждён, доступ пока не открыт. Если вас здесь ждут, следующий вход пройдёт.",
        KindMismatch = "Сайт запрашивал другой тип данных. Обновите QR-код и попробуйте ещё раз.",
        SaveOtherProfile = "Эти данные сайт отдаёт другому профилю Secret Keeper: тому, с которым выполнен вход на сайте.",
        SaveDeclined = "Передачу отклонили на странице сайта.",
        From = "Откуда",
        Ip = "IP-адрес",
        Browser = "Браузер",
        UnknownBrowser = "неизвестный браузер",
    };

    public static readonly Messages En = new()
    {
        AccessDenied = "Sign-in confirmed, but access is not open yet. If you are expected here, your next sign-in will go through.",
        KindMismatch = "The site asked for a different kind of data. Refresh the QR code and try again.",
        SaveOtherProfile = "The site hands this data to another Secret Keeper profile: the one signed in on the site.",
        SaveDeclined = "The transfer was declined on the page of the site.",
        From = "Location",
        Ip = "IP address",
        Browser = "Browser",
        UnknownBrowser = "unknown browser",
    };

    public static Messages DefaultFor(Lang lang) => lang == Lang.Ru ? Ru : En;

    /// <summary>Response language from Accept-Language: the first tag, ru* means ru, anything else is en.</summary>
    public static Lang LangFromAcceptLanguage(string? header)
    {
        var first = (header ?? string.Empty).Split(',')[0].Trim().ToLowerInvariant();
        return first == "ru" || first.StartsWith("ru-", StringComparison.Ordinal) ? Lang.Ru : Lang.En;
    }

    public static Lang ParseLang(string? code) => string.Equals(code, "ru", StringComparison.OrdinalIgnoreCase) ? Lang.Ru : Lang.En;
}
