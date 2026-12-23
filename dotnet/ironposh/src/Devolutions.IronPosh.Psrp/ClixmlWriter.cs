using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Xml;

namespace Devolutions.IronPosh.Psrp;

/// <summary>Writes values in CLIXML (MS-PSRP 2.2.5), as they are in the data of messages: one element, no declaration.</summary>
public static class ClixmlWriter
{
    /// <summary>Writes a value in UTF-8.</summary>
    /// <param name="value">The value.</param>
    /// <param name="key">The session key, which a value with a <see cref="PsSecureString"/> in it needs.</param>
    /// <param name="maxSize">The most bytes to write.</param>
    /// <exception cref="PsrpException">It takes more bytes.</exception>
    /// <exception cref="InvalidOperationException">
    /// A secure string is to be written without a key, or was received encrypted and there is a key now. Without a key,
    /// those that were received encrypted are written as they came: a proxy passes them on.
    /// </exception>
    public static byte[] WriteBytes(PsValue value, SessionKey? key = null, int maxSize = int.MaxValue)
    {
        using var stream = new LimitedStream(maxSize);
        using (var xml = XmlWriter.Create(stream, Settings()))
        {
            new Writer(xml, key).Write(value, null);
        }

        return stream.ToArray();
    }

    private sealed class LimitedStream(int maxSize) : MemoryStream
    {
        /// <summary>In a class derived from <see cref="MemoryStream"/>, the overload for spans calls this one.</summary>
        public override void Write(byte[] buffer, int offset, int count)
        {
            if (Length + count > maxSize)
            {
                throw new PsrpException($"a message is larger than {maxSize} bytes");
            }

            base.Write(buffer, offset, count);
        }
    }

    /// <summary>The same, as a string.</summary>
    /// <param name="value">The value.</param>
    /// <param name="key">The session key.</param>
    /// <inheritdoc cref="WriteBytes" path="/exception"/>
    public static string Write(PsValue value, SessionKey? key = null) => Encoding.UTF8.GetString(WriteBytes(value, key));

    /// <summary>
    /// Whether there is a <see cref="PsSecureString"/> anywhere in a value, so that the session key must be exchanged
    /// before it is sent.
    /// </summary>
    public static bool HasSecureString(PsValue value) => HasSecureString(value, new(ReferenceEqualityComparer.Instance));

    private static bool HasSecureString(PsValue? value, HashSet<PsObject> seen)
    {
        if (value is not PsObject o || !seen.Add(o))
        {
            return value is PsSecureString;
        }

        RuntimeHelpers.EnsureSufficientExecutionStack();
        return o.BaseValue is PsSecureString
            || o.Properties.Any(p => HasSecureString(p.Value, seen))
            || (o is PsCollection items && items.Any<PsValue>(i => HasSecureString(i, seen)))
            || (o is PsDictionary entries && entries.Any<KeyValuePair<PsValue, PsValue>>(e =>
                HasSecureString(e.Key, seen) || HasSecureString(e.Value, seen)));
    }

    private static XmlWriterSettings Settings() => new()
    {
        Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
        OmitXmlDeclaration = true,
        ConformanceLevel = ConformanceLevel.Fragment,
        NewLineHandling = NewLineHandling.None,
    };

    private sealed class Writer(XmlWriter xml, SessionKey? key)
    {
        /// <summary>
        /// The objects already written, or being written: the next time, a <c>Ref</c> to their number is enough.
        /// </summary>
        private readonly Dictionary<PsObject, int> _objects = new(ReferenceEqualityComparer.Instance);

        private readonly Dictionary<string, int> _types = new(StringComparer.Ordinal);

        public void Write(PsValue value, string? name)
        {
            switch (value)
            {
                case PsPrimitive primitive:
                    WritePrimitive(primitive, name);
                    break;
                case PsSecureString { IsEncrypted: true } received when key is null:
                    WriteElement("SS", name, Convert.ToBase64String(received.RawBytes));
                    break;
                case PsSecureString secret:
                    var protector = key ?? throw new InvalidOperationException(
                        "a SecureString can only be sent once the session key is exchanged");
                    WriteElement("SS", name, Convert.ToBase64String(protector.Encrypt(secret)));
                    break;
                case PsObject o:
                    WriteObject(o, name);
                    break;
            }
        }

        private void WritePrimitive(PsPrimitive value, string? name)
        {
            var element = ClixmlElements.Name(value.Kind);
            switch (value.Kind)
            {
                case PsPrimitiveKind.Null:
                    Start(element, name);
                    xml.WriteEndElement();
                    break;
                case PsPrimitiveKind.String or PsPrimitiveKind.ScriptBlock or PsPrimitiveKind.Uri or PsPrimitiveKind.Xml:
                    WriteElement(element, name, ClixmlText.Encode(value.Text!));
                    break;
                case PsPrimitiveKind.Char:
                    WriteElement(element, name, ((int)(char)value.Value!).ToString(CultureInfo.InvariantCulture));
                    break;
                case PsPrimitiveKind.Boolean:
                    WriteElement(element, name, (bool)value.Value! ? "true" : "false");
                    break;
                case PsPrimitiveKind.Bytes:
                    WriteElement(element, name, Convert.ToBase64String((byte[])value.Value!));
                    break;
                default:
                    WriteElement(
                        element, name, value.Text ?? Convert.ToString(value.Value, CultureInfo.InvariantCulture)!);
                    break;
            }
        }

        private void WriteObject(PsObject value, string? name)
        {
            if (_objects.TryGetValue(value, out var number))
            {
                Start("Ref", name);
                WriteNumber(number);
                xml.WriteEndElement();
                return;
            }

            RuntimeHelpers.EnsureSufficientExecutionStack();
            number = _objects.Count;
            _objects.Add(value, number);
            Start("Obj", name);
            WriteNumber(number);
            WriteTypeNames(value.TypeNames);
            if (value.DisplayText is not null)
            {
                xml.WriteElementString("ToString", ClixmlText.Encode(value.DisplayText));
            }

            if (value.BaseValue is not null)
            {
                Write(value.BaseValue, null);
            }

            switch (value)
            {
                case PsCollection collection:
                    xml.WriteStartElement(ClixmlElements.Name(collection.Kind));
                    foreach (var item in collection)
                    {
                        Write(item, null);
                    }

                    xml.WriteEndElement();
                    break;
                case PsDictionary dictionary:
                    xml.WriteStartElement("DCT");
                    foreach (var (entryKey, entryValue) in dictionary)
                    {
                        xml.WriteStartElement("En");
                        Write(entryKey, "Key");
                        Write(entryValue, "Value");
                        xml.WriteEndElement();
                    }

                    xml.WriteEndElement();
                    break;
            }

            WriteProperties("Props", value.Properties, areAdapted: true);
            WriteProperties("MS", value.Properties, areAdapted: false);
            xml.WriteEndElement();
        }

        private void WriteTypeNames(IReadOnlyList<string> names)
        {
            if (names.Count == 0)
            {
                return;
            }

            var all = string.Join('\n', names);
            var isKnown = _types.TryGetValue(all, out var number);
            if (!isKnown)
            {
                number = _types.Count;
                _types.Add(all, number);
            }

            xml.WriteStartElement(isKnown ? "TNRef" : "TN");
            WriteNumber(number);
            if (!isKnown)
            {
                foreach (var name in names)
                {
                    xml.WriteElementString("T", ClixmlText.Encode(name));
                }
            }

            xml.WriteEndElement();
        }

        private void WriteProperties(string element, PsProperties properties, bool areAdapted)
        {
            var isStarted = false;
            foreach (var property in properties)
            {
                if (property.IsAdapted != areAdapted)
                {
                    continue;
                }

                if (!isStarted)
                {
                    xml.WriteStartElement(element);
                    isStarted = true;
                }

                Write(property.Value, property.Name);
            }

            if (isStarted)
            {
                xml.WriteEndElement();
            }
        }

        private void Start(string element, string? name)
        {
            xml.WriteStartElement(element);
            if (name is not null)
            {
                xml.WriteAttributeString("N", ClixmlText.Encode(name));
            }
        }

        private void WriteElement(string element, string? name, string text)
        {
            Start(element, name);
            xml.WriteString(text);
            xml.WriteEndElement();
        }

        private void WriteNumber(int number) =>
            xml.WriteAttributeString("RefId", number.ToString(CultureInfo.InvariantCulture));
    }
}
