//! The interfaces, one type for each.

use ironmsrpc_core::Uuid;
use ironmsrpc_dcom::{DualStringArray, MInterfacePointer, ObjRef, ObjRefKind, OrpcResponse, orpc_request};
use ironmsrpc_ndr::{DecodeResult, EncodeResult, NdrDecoder, NdrEncoder};
use ironmsrpc_tokio::dcom::{ComObject, DcomClient, orpc_this};
use ironmsrpc_tokio::{Error, Result, check_entries};

use crate::constants::{
    CLSID_ADMIN_MANAGER, CLSID_WRITABLE_ADMIN_MANAGER, IID_ADMIN_MANAGER, IID_ELEMENT, IID_WRITABLE_ADMIN_MANAGER,
    opnum,
};
use crate::value::{Value, read_bstr, write_bstr};

/// Calls a method: writes its `[in]` parameters, reads its `[out]` ones, and checks the HRESULT.
async fn call<T>(
    object: &ComObject,
    operation: &'static str,
    opnum: u16,
    write: impl FnOnce(&mut NdrEncoder) -> EncodeResult<()>,
    read: impl FnOnce(&mut NdrDecoder<'_>) -> DecodeResult<T>,
) -> Result<T> {
    let stub = orpc_request(&orpc_this(), write)?;
    let stub = object.call(opnum, &stub).await?;
    let mut response = OrpcResponse::decode(&stub)?;
    let result = read(&mut response.decoder)?;
    let status: u32 = response.decoder.read_value()?;
    if ironmsrpc_dcom::hresult::failed(status) {
        return Err(Error::Status { operation, status });
    }
    Ok(result)
}

/// Calls a method whose result is an object, which may be NULL.
async fn call_object(
    object: &ComObject,
    operation: &'static str,
    opnum: u16,
    write: impl FnOnce(&mut NdrEncoder) -> EncodeResult<()>,
) -> Result<Option<ComObject>> {
    let pointer: Option<MInterfacePointer> = call(object, operation, opnum, write, |d| d.read_value()).await?;
    match pointer {
        Some(pointer) => Ok(Some(object.unmarshal(&pointer.objref()?).await?)),
        None => Ok(None),
    }
}

fn required(object: Option<ComObject>, operation: &str) -> Result<ComObject> {
    object.ok_or_else(|| Error::Protocol(format!("{operation} returned no object")))
}

fn nothing(_: &mut NdrEncoder) -> EncodeResult<()> {
    Ok(())
}

fn no_result(_: &mut NdrDecoder<'_>) -> DecodeResult<()> {
    Ok(())
}

async fn count(object: &ComObject, operation: &'static str) -> Result<u32> {
    let count = call(object, operation, opnum::COUNT, nothing, |d| d.read_value()).await?;
    check_entries(operation, count as usize)?;
    Ok(count)
}

/// `IAppHostAdminManager`, or `IAppHostWritableAdminManager`: the configuration of a server.
#[derive(Debug)]
pub struct AdminManager {
    object: ComObject,
}

impl AdminManager {
    /// A manager that reads, starts, stops and recycles, but changes no configuration.
    pub async fn read_only(dcom: &DcomClient) -> Result<Self> {
        Self::activate(dcom, CLSID_ADMIN_MANAGER, IID_ADMIN_MANAGER).await
    }

    /// A manager that also changes the configuration, once [`commit_changes`](Self::commit_changes) is called.
    pub async fn writable(dcom: &DcomClient) -> Result<Self> {
        Self::activate(dcom, CLSID_WRITABLE_ADMIN_MANAGER, IID_WRITABLE_ADMIN_MANAGER).await
    }

    async fn activate(dcom: &DcomClient, clsid: Uuid, iid: Uuid) -> Result<Self> {
        Ok(Self {
            object: dcom.activate(clsid, iid).await?,
        })
    }

    pub const fn com_object(&self) -> &ComObject {
        &self.object
    }

    /// Section `section`, such as `system.webServer/defaultDocument`, as it applies at `path`, such as
    /// [`APPHOST`](crate::APPHOST).
    pub async fn section(&self, section: &str, path: &str) -> Result<Element> {
        let operation = "GetAdminSection";
        let object = call_object(&self.object, operation, opnum::MANAGER_GET_ADMIN_SECTION, |e| {
            write_bstr(e, section)?;
            write_bstr(e, path)
        })
        .await?;
        Ok(Element::new(required(object, operation)?))
    }

    /// Metadata `name` of the manager, such as `availableSections`.
    pub async fn metadata(&self, name: &str) -> Result<Value> {
        get_metadata(&self.object, opnum::MANAGER_GET_METADATA, name).await
    }

    pub async fn set_metadata(&self, name: &str, value: &Value) -> Result<()> {
        set_metadata(&self.object, opnum::MANAGER_SET_METADATA, name, value).await
    }

    /// The configuration path that changes are written to.
    pub async fn commit_path(&self) -> Result<String> {
        self.check_writable("CommitPath")?;
        call(
            &self.object,
            "CommitPath",
            opnum::MANAGER_GET_COMMIT_PATH,
            nothing,
            read_bstr,
        )
        .await
    }

    /// Sets the configuration path that changes are written to, which is refused while there are changes.
    pub async fn set_commit_path(&self, path: &str) -> Result<()> {
        let operation = "CommitPath";
        self.check_writable(operation)?;
        let write = |e: &mut NdrEncoder| write_bstr(e, path);
        call(
            &self.object,
            operation,
            opnum::MANAGER_SET_COMMIT_PATH,
            write,
            no_result,
        )
        .await
    }

    /// Writes the changes made to the sections of this manager.
    pub async fn commit_changes(&self) -> Result<()> {
        let operation = "CommitChanges";
        self.check_writable(operation)?;
        call(
            &self.object,
            operation,
            opnum::MANAGER_COMMIT_CHANGES,
            nothing,
            no_result,
        )
        .await
    }

    fn check_writable(&self, operation: &str) -> Result<()> {
        if self.object.iid() == IID_WRITABLE_ADMIN_MANAGER {
            return Ok(());
        }
        Err(Error::Protocol(format!("{operation} needs the writable manager")))
    }
}

async fn get_metadata(object: &ComObject, opnum: u16, name: &str) -> Result<Value> {
    call(object, "GetMetadata", opnum, |e| write_bstr(e, name), Value::read).await
}

async fn set_metadata(object: &ComObject, opnum: u16, name: &str, value: &Value) -> Result<()> {
    let write = |e: &mut NdrEncoder| {
        write_bstr(e, name)?;
        value.write(e)
    };
    call(object, "SetMetadata", opnum, write, no_result).await
}

/// `IAppHostElement`: a section, or an element of one, with its properties, child elements, collection and
/// methods.
#[derive(Debug)]
pub struct Element {
    object: ComObject,
    /// The address of the server's object resolver, for the reference that [`ElementCollection::add`] sends.
    resolver: Option<DualStringArray>,
}

impl Element {
    const fn new(object: ComObject) -> Self {
        Self { object, resolver: None }
    }

    pub const fn com_object(&self) -> &ComObject {
        &self.object
    }

    pub async fn name(&self) -> Result<String> {
        call(&self.object, "Name", opnum::ELEMENT_NAME, nothing, read_bstr).await
    }

    /// The property `name`.
    pub async fn property(&self, name: &str) -> Result<Property> {
        let operation = "GetPropertyByName";
        let write = |e: &mut NdrEncoder| write_bstr(e, name);
        let object = call_object(&self.object, operation, opnum::ELEMENT_GET_PROPERTY_BY_NAME, write).await?;
        Ok(Property {
            object: required(object, operation)?,
        })
    }

    /// All properties, those that are not set included.
    pub async fn properties(&self) -> Result<Vec<Property>> {
        let Some(list) = call_object(&self.object, "Properties", opnum::ELEMENT_PROPERTIES, nothing).await? else {
            return Ok(Vec::new());
        };
        let mut properties = Vec::new();
        for index in 0..count(&list, "Properties").await? {
            let object = item(&list, "Properties", &Value::U32(index)).await?;
            properties.push(Property { object });
        }
        Ok(properties)
    }

    /// The child element `name`.
    pub async fn element(&self, name: &str) -> Result<Self> {
        let operation = "GetElementByName";
        let write = |e: &mut NdrEncoder| write_bstr(e, name);
        let object = call_object(&self.object, operation, opnum::ELEMENT_GET_ELEMENT_BY_NAME, write).await?;
        Ok(Self::new(required(object, operation)?))
    }

    /// The child elements. The items of the element's [`collection`](Self::collection) are not among them.
    pub async fn child_elements(&self) -> Result<Vec<Self>> {
        let operation = "ChildElements";
        let Some(list) = call_object(&self.object, operation, opnum::ELEMENT_CHILD_ELEMENTS, nothing).await? else {
            return Ok(Vec::new());
        };
        let mut elements = Vec::new();
        for index in 0..count(&list, operation).await? {
            let object = item(&list, operation, &Value::U32(index)).await?;
            elements.push(Self::new(object));
        }
        Ok(elements)
    }

    /// The collection of the element, if it has one.
    pub async fn collection(&self) -> Result<Option<ElementCollection>> {
        let object = call_object(&self.object, "Collection", opnum::ELEMENT_COLLECTION, nothing).await?;
        Ok(object.map(|object| ElementCollection { object }))
    }

    /// Metadata `name`, such as `isLocked` or `deepestPathSet`.
    pub async fn metadata(&self, name: &str) -> Result<Value> {
        get_metadata(&self.object, opnum::ELEMENT_GET_METADATA, name).await
    }

    pub async fn set_metadata(&self, name: &str, value: &Value) -> Result<()> {
        set_metadata(&self.object, opnum::ELEMENT_SET_METADATA, name, value).await
    }

    /// Removes what the commit path sets in this element.
    pub async fn clear(&self) -> Result<()> {
        call(&self.object, "Clear", opnum::ELEMENT_CLEAR, nothing, no_result).await
    }

    /// The method `name`, such as `Recycle` of an application pool.
    pub async fn method(&self, name: &str) -> Result<Method> {
        let object = call_object(&self.object, "Methods", opnum::ELEMENT_METHODS, nothing).await?;
        let list = required(object, "Methods")?;
        Ok(Method {
            object: item(&list, "Methods", &Value::from(name)).await?,
        })
    }

    /// The names of the methods.
    pub async fn method_names(&self) -> Result<Vec<String>> {
        let Some(list) = call_object(&self.object, "Methods", opnum::ELEMENT_METHODS, nothing).await? else {
            return Ok(Vec::new());
        };
        let mut names = Vec::new();
        for index in 0..count(&list, "Methods").await? {
            let method = item(&list, "Methods", &Value::U32(index)).await?;
            names.push(call(&method, "Name", opnum::METHOD_NAME, nothing, read_bstr).await?);
        }
        Ok(names)
    }
}

/// `Item` of a collection, by index or name.
async fn item(list: &ComObject, operation: &'static str, index: &Value) -> Result<ComObject> {
    let object = call_object(list, operation, opnum::ITEM, |e| index.write(e)).await?;
    required(object, operation)
}

/// `IAppHostElementCollection`: elements of one kind that are added and deleted.
#[derive(Debug)]
pub struct ElementCollection {
    object: ComObject,
}

impl ElementCollection {
    pub async fn len(&self) -> Result<u32> {
        count(&self.object, "Collection").await
    }

    pub async fn is_empty(&self) -> Result<bool> {
        Ok(self.len().await? == 0)
    }

    pub async fn item(&self, index: u32) -> Result<Element> {
        Ok(Element::new(item(&self.object, "Item", &Value::U32(index)).await?))
    }

    pub async fn items(&self) -> Result<Vec<Element>> {
        let mut items = Vec::new();
        for index in 0..self.len().await? {
            items.push(self.item(index).await?);
        }
        Ok(items)
    }

    /// A new element, which is in the collection once [`add`](Self::add) is called. `name` is that of the
    /// collection's elements, such as `add`, `site` or `virtualDirectory`.
    pub async fn create(&self, name: &str) -> Result<Element> {
        let operation = "CreateNewElement";
        let write = |e: &mut NdrEncoder| write_bstr(e, name);
        let pointer: Option<MInterfacePointer> = call(
            &self.object,
            operation,
            opnum::COLLECTION_CREATE_NEW_ELEMENT,
            write,
            |d| d.read_value(),
        )
        .await?;
        let pointer = pointer.ok_or_else(|| Error::Protocol(format!("{operation} returned no object")))?;
        let objref = pointer.objref()?;
        Ok(Element {
            object: self.object.unmarshal(&objref).await?,
            resolver: objref.resolver_address().cloned(),
        })
    }

    /// Adds an element that [`create`](Self::create) returned, before the one at `position`, or last.
    pub async fn add(&self, element: &Element, position: Option<u32>) -> Result<()> {
        let position = match position {
            Some(position) => i32::try_from(position)
                .map_err(|_| Error::Protocol(String::from("the position in the collection is too large")))?,
            None => -1,
        };
        let resolver_address = element
            .resolver
            .clone()
            .ok_or_else(|| Error::Protocol(String::from("only an element that `create` returned can be added")))?;
        // The server takes the references that the pointer carries: they are not those of `element`.
        let lent = element.object.query_interface(IID_ELEMENT).await?;
        let pointer = MInterfacePointer::from_objref(&ObjRef {
            iid: IID_ELEMENT,
            kind: ObjRefKind::Standard {
                std: *lent.std_objref(),
                // A server knows its own objects by it.
                resolver_address,
            },
        });
        let write = |e: &mut NdrEncoder| {
            e.write_value(&Some(pointer))?;
            e.write_value(&position)
        };
        call(
            &self.object,
            "AddElement",
            opnum::COLLECTION_ADD_ELEMENT,
            write,
            no_result,
        )
        .await
    }

    pub async fn delete(&self, index: u32) -> Result<()> {
        let write = |e: &mut NdrEncoder| Value::U32(index).write(e);
        let opnum = opnum::COLLECTION_DELETE_ELEMENT;
        call(&self.object, "DeleteElement", opnum, write, no_result).await
    }

    pub async fn clear(&self) -> Result<()> {
        call(&self.object, "Clear", opnum::COLLECTION_CLEAR, nothing, no_result).await
    }
}

/// `IAppHostProperty`.
#[derive(Debug)]
pub struct Property {
    object: ComObject,
}

impl Property {
    pub async fn name(&self) -> Result<String> {
        call(&self.object, "Name", opnum::PROPERTY_NAME, nothing, read_bstr).await
    }

    /// The value. An encrypted property, such as a password, comes in clear.
    pub async fn value(&self) -> Result<Value> {
        call(&self.object, "Value", opnum::PROPERTY_GET_VALUE, nothing, Value::read).await
    }

    /// The value as text, with the names of the schema for an enumeration.
    pub async fn string_value(&self) -> Result<String> {
        call(
            &self.object,
            "StringValue",
            opnum::PROPERTY_STRING_VALUE,
            nothing,
            read_bstr,
        )
        .await
    }

    /// Sets the value. The server also takes the name of a value of an enumeration.
    pub async fn set_value(&self, value: &Value) -> Result<()> {
        let write = |e: &mut NdrEncoder| value.write(e);
        call(&self.object, "Value", opnum::PROPERTY_SET_VALUE, write, no_result).await
    }

    /// Goes back to the inherited or default value.
    pub async fn clear(&self) -> Result<()> {
        call(&self.object, "Clear", opnum::PROPERTY_CLEAR, nothing, no_result).await
    }

    /// Metadata `name`, such as `isDefaultValue` or `isPropertyEncrypted`.
    pub async fn metadata(&self, name: &str) -> Result<Value> {
        get_metadata(&self.object, opnum::PROPERTY_GET_METADATA, name).await
    }

    pub async fn set_metadata(&self, name: &str, value: &Value) -> Result<()> {
        set_metadata(&self.object, opnum::PROPERTY_SET_METADATA, name, value).await
    }
}

/// `IAppHostMethod`: a method of an element, which the server runs at once, without a commit.
#[derive(Debug)]
pub struct Method {
    object: ComObject,
}

impl Method {
    /// Runs the method with `inputs`, the properties of its input element, and returns its output element.
    pub async fn execute(&self, inputs: &[(&str, Value)]) -> Result<Option<Element>> {
        let operation = "CreateInstance";
        let instance = call_object(&self.object, operation, opnum::METHOD_CREATE_INSTANCE, nothing).await?;
        let instance = required(instance, operation)?;
        if !inputs.is_empty() {
            let object = call_object(&instance, "Input", opnum::INSTANCE_INPUT, nothing).await?;
            let input = Element::new(required(object, "Input")?);
            for (name, value) in inputs {
                input.property(name).await?.set_value(value).await?;
            }
        }
        call(&instance, "Execute", opnum::INSTANCE_EXECUTE, nothing, no_result).await?;
        let output = call_object(&instance, "Output", opnum::INSTANCE_OUTPUT, nothing).await?;
        Ok(output.map(Element::new))
    }
}
