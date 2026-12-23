# ironwmi-wmio

The WMI object encoding ([MS-WMIO]): classes and instances as they travel in `IWbemClassObject` blobs and
in the object arrays of [MS-WMI], with qualifiers, properties, methods and CIM values.

- `EncodingUnit` (signature and length), `ObjectBlock` (the `EncodingUnitObjectBlock` of
  `WBEMOBJECT_CLASS` / `WBEMOBJECT_INSTANCE`) and `InstanceNoClass` (`WBEMOBJECT_INSTANCE_NOCLASS`,
  decoded against a class received earlier), with `ObjectFlags` and the `Decoration` (server and
  namespace).
- Classes: `ClassType` (parent and current `ClassAndMethods`), `ClassPart` (name, derivation list,
  qualifiers, properties with their NdTable flags and default values) and `Method` (qualifiers and the
  `__PARAMETERS` input and output signatures).
- Instances: `InstanceType` (class part and `InstancePart`: class name, values, instance and property
  qualifiers); `InstanceType::get` resolves class defaults and `InstanceType::properties` iterates over the values. `ClassType::spawn_instance` and
  `Method::input_parameters` create instances to fill with `InstanceType::set`, which checks and converts
  the type of the value (`CimValue::conform`).
- `ObjectPath` builds relative object paths (`Class.Key="value"`, `Class=@`) with WMI escaping, and
  `InstanceType::relative_path` derives the `__RELPATH` of an instance from its `key` properties.
- `CimType` / `CimValue`: every CIM base type and arrays of them, date-times, references and embedded
  objects; `CimValue::as_date_time` gives a date-time as a `SystemTime` with its UTC offset, or a `Duration`; `Qualifier` with `QualifierFlavor`.

Heap references are resolved on decoding (string dictionary references included) and laid out again on
encoding, items in the order Windows uses, so the examples of [MS-WMIO] 3 re-encode byte for byte apart
from garbage left in their heaps and random padding. Decoders tolerate unreferenced heap octets and
trailing octets within an object length, and limit the nesting of embedded objects to `MAX_DEPTH`.

A decoded `ClassPart` keeps its original octets (`ClassPart::encoded`), and the encoder writes them back
while the class is unchanged: Windows rejects an instance (`PutInstance`, `WBEM_E_INVALID_CLASS`) whose class
part differs from its own encoding of the class, which has zero-filled slack at the end of the heap.
Instances of such a class use its original ValueTable layout. `ObjectBlock::clear_encodings` drops these
octets to force a re-encoding.

This crate performs no I/O.

## Limitations

- Instance values of a class built in code, or changed after decoding, are laid out in the ValueTable as the
  encoder lays them out (packed in declaration order).
- In a re-encoded class part, the unused bits of NdTables, `MethodCountPadding`, `MethodPadding` and heap
  garbage are not preserved.
- A NULL qualifier value or array element is rejected.
- The length after a derivation list entry is written as the octet length of the Encoded-String; [MS-WMIO]
  2.2.18 calls it a character count, which is the same for compressed strings.

[MS-WMIO]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmio/
[MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
