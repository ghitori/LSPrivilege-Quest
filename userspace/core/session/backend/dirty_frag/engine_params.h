#ifndef LSPRIVILEGE_DIRTY_FRAG_ENGINE_PARAMS_H
#define LSPRIVILEGE_DIRTY_FRAG_ENGINE_PARAMS_H

#include "session/backend/dirty_frag/engine_state.h"

#define DF_CFG(field) (lspriv_dirty_frag_cfg()->field)
#define g_encap_port (lspriv_dirty_frag_state()->encap_port)
#define g_sender_port (lspriv_dirty_frag_state()->sender_port)
#define g_spi (lspriv_dirty_frag_state()->spi)
#define g_aes_key (lspriv_dirty_frag_state()->aes_key)
#define g_seq (lspriv_dirty_frag_state()->seq)
#define g_libcxx_r (lspriv_dirty_frag_state()->libcxx_r)
#define libcxx_ko_target (lspriv_dirty_frag_state()->libcxx_ko_target)

#endif /* LSPRIVILEGE_DIRTY_FRAG_ENGINE_PARAMS_H */
