namespace Veil.Mesh;

// Independent per peer. Losing authorization always overrides hysteresis.
internal sealed class LinkHealth
{
    private int _good;
    private int _bad;
    public bool Direct { get; private set; }

    public bool Observe(bool leased, bool reachable)
    {
        if (!leased)
        {
            _good = _bad = 0;
            return Direct = false;
        }
        _good = reachable ? Math.Min(3, _good + 1) : 0;
        _bad = reachable ? 0 : Math.Min(2, _bad + 1);
        if (_good == 3) Direct = true;
        if (_bad == 2) Direct = false;
        return Direct;
    }
}
