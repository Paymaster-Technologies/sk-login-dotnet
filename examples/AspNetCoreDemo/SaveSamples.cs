// What the demo hands to the vault: a record of a type the app knows, and two of the site's own types.
// Everything is made up; the values that look secret are random for each request.

using System.Security.Cryptography;
using Paymastech.SkLogin;

static class SaveSamples
{
    /// <summary>The records of a sample by its name on the page; null for a name the demo does not know.</summary>
    /// <param name="sample">the name the page sent: password, gift-card, recovery-codes</param>
    /// <param name="site">the site of the service: its host names the site's own record types</param>
    public static IReadOnlyList<SaveRecord>? For(string? sample, string site)
    {
        var host = site.Split('/')[0];
        return sample switch
        {
            // A type the app knows: the record lands in the vault as a password.
            "password" => new[]
            {
                new SaveRecord
                {
                    Type = "login-password",
                    TypeName = "Password",
                    Title = "Demo account",
                    Fields = new[]
                    {
                        new SaveField { Key = "login", Name = "Login", Value = "demo-user" },
                        new SaveField { Key = "password", Name = "Password", Value = Base64Url(9), Type = SaveFieldKind.Secret },
                    },
                },
            },
            // The site's own types: "<host>:<name>", the app keeps them as data of the site.
            "gift-card" => new[]
            {
                new SaveRecord
                {
                    Type = $"{host}:gift-card",
                    TypeName = "Gift card",
                    Title = "Gift card for 30 USD",
                    Description = "Name the code at the checkout. Valid until the end of the year.",
                    Fields = new[]
                    {
                        // Copy: a value the person takes out of the record, the app shows a copy icon at it.
                        new SaveField { Key = "number", Name = "Number", Value = "4400 1234", Copy = true },
                        new SaveField { Key = "code", Name = "Code", Value = "7QX9-2MLD", Type = SaveFieldKind.Secret },
                        new SaveField { Name = "Terms", Value = "One purchase.\nNot combined with other cards.", Type = SaveFieldKind.Multiline },
                    },
                },
            },
            "recovery-codes" => new[]
            {
                new SaveRecord
                {
                    Type = $"{host}:recovery-codes",
                    TypeName = "Recovery codes",
                    Description = "Each code signs you in once when the second factor is not at hand.",
                    Fields = new[]
                    {
                        new SaveField
                        {
                            Key = "codes",
                            Name = "Codes",
                            Value = string.Join('\n', Enumerable.Range(0, 6).Select(_ => Convert.ToHexString(RandomNumberGenerator.GetBytes(5)).ToLowerInvariant())),
                            Type = SaveFieldKind.Secret,
                        },
                    },
                },
            },
            _ => null,
        };
    }

    private static string Base64Url(int bytes) =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(bytes)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
