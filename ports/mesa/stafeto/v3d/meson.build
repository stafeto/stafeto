# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
# SPDX-License-Identifier: MIT

# The lower layer of v3d on stafeto, and its tests on the host with a stub
# service (tools/build-mesa.py --v3d-test). v3d_stafeto_break.h is written by
# the build: empty, or one deliberate break.

libv3d_stafeto = static_library(
  'v3d_stafeto',
  files('v3d_stafeto.c'),
  include_directories : [
    inc_src, inc_include, inc_gallium, inc_gallium_aux, inc_broadcom,
    inc_gallium_drivers,
  ],
  dependencies : [idep_nir_headers, idep_mesautil, idep_xmlconfig],
)

executable(
  'v3d_stafeto_test',
  files('test.c', 'stub.c'),
  include_directories : [
    inc_src, inc_include, inc_gallium, inc_gallium_aux, inc_broadcom,
    inc_gallium_drivers,
  ],
  # libv3d and the layer call each other.
  link_with : [libv3d_stafeto, libv3d, libbroadcom_v3d, libgallium, libbroadcom_cle,
               libbroadcom_perfcntrs],
  dependencies : [idep_nir, idep_mesautil, idep_xmlconfig, dep_zlib, dep_expat, dep_m,
                  dep_thread],
  build_by_default : false,
)
