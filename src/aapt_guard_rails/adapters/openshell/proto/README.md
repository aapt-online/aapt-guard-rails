# Vendored OpenShell protos

`supervisor_middleware.proto` and `extension.proto` are copied unchanged from
[ai-openshell/openshell](https://github.com/ai-openshell/openshell) at tag
`v0.1.12` (`proto/` directory). They are Apache-2.0, copyright NVIDIA
CORPORATION & AFFILIATES; the SPDX headers are kept.

The `*_pb2.py` / `*_pb2_grpc.py` files are generated. To regenerate after
bumping the vendored protos:

```bash
pip install "grpcio-tools>=1.86" "protobuf>=7.35"
P=src/aapt_guard_rails/adapters/openshell/proto
python -m grpc_tools.protoc -I"$P" --python_out="$P" --grpc_python_out="$P" \
    "$P/supervisor_middleware.proto" "$P/extension.proto"
# make the cross-file imports package-relative
sed -i '' 's/^import extension_pb2 as extension__pb2/from . import extension_pb2 as extension__pb2/' "$P/supervisor_middleware_pb2.py"
sed -i '' 's/^import supervisor_middleware_pb2 as supervisor__middleware__pb2/from . import supervisor_middleware_pb2 as supervisor__middleware__pb2/' "$P/supervisor_middleware_pb2_grpc.py"
rm -f "$P/extension_pb2_grpc.py"   # extension.proto declares no service
```

The generated code carries the protobuf version it was built with; the
`openshell` extra pins `protobuf` to at least that version.
