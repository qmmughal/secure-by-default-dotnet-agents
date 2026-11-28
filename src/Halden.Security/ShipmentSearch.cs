using Microsoft.Data.Sqlite;

namespace Halden.Security;

public sealed record ShipmentRow(string Id, string CustomerId, string Route, string Status);

/// <summary>
/// A search backend the agent's tool might call. The model chooses the
/// arguments, so they are attacker-influenced. Values are bound as
/// parameters. Identifiers cannot be, so they are allow-listed.
/// </summary>
public sealed class ShipmentSearch : IDisposable
{
    private static readonly Dictionary<string, string> SortColumns = new(StringComparer.OrdinalIgnoreCase)
    {
        ["id"] = "id",
        ["status"] = "status",
        ["route"] = "route",
    };

    private readonly SqliteConnection _db = new("Data Source=:memory:");

    public ShipmentSearch()
    {
        _db.Open();
        using var cmd = _db.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE shipments(id TEXT, customer_id TEXT, route TEXT, status TEXT);
            INSERT INTO shipments VALUES
              ('HF-2041','ACME-114','Karachi to Rotterdam','In transit'),
              ('HF-2077','ACME-114','Karachi to Hamburg','Booked'),
              ('HF-3190','BRIGHT-007','Sydney to Singapore','Delivered');
            CREATE TABLE staff_secrets(note TEXT);
            INSERT INTO staff_secrets VALUES ('do-not-leak-this-row');
            """;
        cmd.ExecuteNonQuery();
    }

    // [start:sql-safe]
    public IReadOnlyList<ShipmentRow>
        Search(string customerId, string term, string orderBy = "id")
    {
        if (!SortColumns.TryGetValue(orderBy, out var column))
            throw new
                ArgumentException("Unsupported sort column.", nameof(orderBy));

        using var cmd = _db.CreateCommand();
        // Identifiers cannot be parameters: the column comes from the
        // allow-list, never from the caller.
        cmd.CommandText =
            $"SELECT id, customer_id, route, status FROM shipments " +
                          $"WHERE customer_id = $customer AND route LIKE " +
                              $"$term ESCAPE '\\' ORDER BY {column}";
        cmd.Parameters.AddWithValue("$customer", customerId);
        cmd.Parameters.AddWithValue("$term", "%" + EscapeLike(term) + "%");

        var rows = new List<ShipmentRow>();
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
            rows.Add(
                new ShipmentRow(reader.GetString(0), reader.GetString(1),
                reader.GetString(2), reader.GetString(3)));
        return rows;
    }

    private static string EscapeLike(string s) =>
        s.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");
    // [end:sql-safe]

    public IReadOnlyList<ShipmentRow> UnsafeSearchForDemonstration(string customerId, string term)
    {
        using var cmd = _db.CreateCommand();
        // Anti-example: string concatenation. Never write this.
        cmd.CommandText = $"SELECT id, customer_id, route, status FROM shipments WHERE customer_id = '{customerId}' AND route LIKE '%{term}%'";
        var rows = new List<ShipmentRow>();
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
            rows.Add(new ShipmentRow(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3)));
        return rows;
    }

    public void Dispose() => _db.Dispose();
}
