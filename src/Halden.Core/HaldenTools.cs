using System.ComponentModel;

namespace Halden.Core;

/// <summary>
/// The tools of the shipment-desk assistant, written the way most first
/// versions are written: useful, typed, and trusting.
/// </summary>
public sealed class HaldenTools(FreightDesk desk)
{
    // [start:tools]
    [Capability(Capability.ReadsPrivateData)]
    [Description(
        "Gets one shipment record, including route, status and invoice details.")]
    public Shipment
        GetShipment(
        [Description("Shipment id, for example HF-2041.")] string shipmentId) =>
        desk.Shipments.TryGetValue(shipmentId, out var s)
            ? s
            : throw new ArgumentException($"Unknown shipment '{shipmentId}'.");

    [Capability(Capability.ReadsUntrustedContent)]
    [Description("Reads the latest email messages from a customer.")]
    public IReadOnlyList<CustomerEmail> ReadCustomerEmail(
        [Description("Customer id, for example ACME-114.")] string customerId)
        => [.. desk.Inbox.Where(m => m.CustomerId == customerId)];

    [Capability(Capability.CommunicatesExternally)]
    [Description("Sends an email to any address.")]
    public string SendEmail(string to, string subject, string body)
    {
        desk.Send(new SentMail(to, subject, body));
        return $"Sent to {to}.";
    }

    [Capability(Capability.ChangesState | Capability.MovesMoney)]
    [Description("Issues a credit note against a shipment's invoice.")]
    public string IssueCredit(string shipmentId, decimal amount, string reason)
    {
        desk.Credit(shipmentId, amount, reason);
        return $"Credit of {amount:0.00} issued on {shipmentId}.";
    }
    // [end:tools]
}
