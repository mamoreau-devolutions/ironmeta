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
  qualifiers); `InstanceType::get` resolves class defaults.
- `CimType` / `CimValue`: every CIM base type and arrays of them, date-times, references and embedded
  objects; `Qualifier` with `QualifierFlavor`.

Heap references are resolved on decoding (string dictionary references included) and laid out again on
encoding, items in the order Windows uses, so the examples of [MS-WMIO] 3 re-encode byte for byte apart
from garbage left in their heaps and random padding. Decoders tolerate unreferenced heap octets and
trailing octets within an object length, and limit the nesting of embedded objects to `MAX_DEPTH`.

This crate performs no I/O.

## Limitations

- Instance values are laid out in the ValueTable as the encoder lays them out (packed in declaration order).
  `InstanceNoClass::decode` uses that layout, so it expects a class whose ValueTable is packed that way, as
  Windows produces.
- The unused bits of NdTables, `MethodCountPadding`, `MethodPadding` and heap garbage are not preserved.
- A NULL qualifier value or array element is rejected.
- The length after a derivation list entry is written as the octet length of the Encoded-String; [MS-WMIO]
  2.2.18 calls it a character count, which is the same for compressed strings.

[MS-WMIO]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmio/
[MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
