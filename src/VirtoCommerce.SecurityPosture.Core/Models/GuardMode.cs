namespace VirtoCommerce.SecurityPosture.Core.Models;

// Security Guard: risky security operations are checked before they happen, in the mode the installation runs in.
// Off: nothing is checked or recorded. Observe (default on a new installation): everything is recorded, nothing is blocked.
// Protect: a risky change goes through only for an operator with active access to its group; rate limits are on.

public enum GuardMode
{
    Off = -1,
    Observe = 0,
    Protect = 1,
}
