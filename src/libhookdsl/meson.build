incdir = include_directories('..', '../..')

libhookdsl = static_library('hookdsl',
    'expr.cpp',
    'auto.cpp',
    'config_loader.cpp',
    'runtime.cpp',
    include_directories : incdir,
    dependencies : [jsonc],
    link_args : hardened_link_args
)

hookdsl_check = executable('hookdsl_check',
    sources : 'check.cpp',
    include_directories : incdir,
    dependencies : [jsonc],
    link_with : libhookdsl,
    install : false
)
test('hookdsl_check', hookdsl_check)
