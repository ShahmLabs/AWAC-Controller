import sys
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

runtime = Path(__file__).resolve().parents[2] / 'code-direct-27b-v1'
with patch.object(sys, 'path', [str(runtime)] + sys.path):
    import native_chat as chat


class NativeChatPolicyTests(unittest.TestCase):
    def setUp(self):
        self.user = {'role': 'user', 'content': 'Reply in Arabic: مرحبا'}
        self.model = chat.MODEL_4B

    def request(self, messages, **options):
        return chat.openai_chat_to_native(dict(model=self.model, messages=messages, **options), self.model)

    def test_openai_preserves_application_and_user(self):
        messages = [{'role': 'system', 'content': 'Translate accurately.'}, self.user]
        original = deepcopy(messages)
        result = self.request(messages, stream=True)
        self.assertEqual(messages, original)
        self.assertEqual(result['messages'][1], self.user)
        self.assertTrue(result['messages'][0]['content'].startswith('Translate accurately.'))
        self.assertIn('English unless', result['messages'][0]['content'])
        self.assertEqual(self.request(result['messages'])['messages'], result['messages'])

    def test_generate_and_agent_policy(self):
        result = chat.ollama_generate_to_native({'model': self.model, 'prompt': 'Hi'}, self.model, 4096)
        self.assertIn(chat.REPLY_DEFAULTS, result['messages'][0]['content'])
        self.assertNotIn(chat.AGENT_DEFAULTS, result['messages'][0]['content'])
        tools = [{'type': 'function', 'function': {'name': 'read'}}]
        result = self.request([self.user], tools=tools)
        self.assertEqual(result['tools'], tools)
        self.assertIn(chat.AGENT_DEFAULTS, result['messages'][0]['content'])

    def test_tools_added_after_plain_chat_get_safeguards_once(self):
        plain = self.request([self.user])['messages']
        tools = [{'type': 'function', 'function': {'name': 'read'}}]
        agent = self.request(plain, tools=tools)['messages']
        self.assertEqual(agent[0]['content'].count(chat.REPLY_DEFAULTS), 1)
        self.assertIn(chat.AGENT_DEFAULTS, agent[0]['content'])
        self.assertEqual(self.request(agent, tools=tools)['messages'], agent)

    def test_repeat_requires_matching_results_calls_and_ids(self):
        rows = [self.user]
        for index in ('a', 'b'):
            call = {'id': index, 'function': {'name': 'read', 'arguments': '{}'}}
            rows += [{'role': 'assistant', 'content': None, 'tool_calls': [call]},
                     {'role': 'tool', 'content': 'same', 'tool_call_id': index}]
        original = deepcopy(rows)
        result = self.request(rows)['messages']
        self.assertIn(chat.REPEAT_HINT, result[0]['content'])
        self.assertEqual(result[1:], original)
        rows[-1]['content'] = 'changed'
        self.assertNotIn(chat.REPEAT_HINT, self.request(rows)['messages'][0]['content'])
        rows[-1].update(content='same', tool_call_id='wrong')
        self.assertFalse(chat._repeated_tool_result(rows))
        rows[-1]['tool_call_id'] = 'b'
        rows[-2]['tool_calls'][0]['function']['arguments'] = '{"path":"x"}'
        self.assertFalse(chat._repeated_tool_result(rows))

    def test_ollama_tool_ids_and_arguments(self):
        rows = [self.user]
        for _ in range(2):
            call = {'function': {'name': 'check', 'arguments': {'n': 1}}}
            rows += [{'role': 'assistant', 'tool_calls': [call]},
                     {'role': 'tool', 'tool_name': 'check', 'content': 'unchanged'}]
        result = chat.ollama_chat_to_native(dict(model=self.model, messages=rows), self.model, 4096)
        self.assertIn(chat.REPEAT_HINT, result['messages'][0]['content'])
        self.assertEqual(result['messages'][-1]['tool_call_id'], result['messages'][-2]['tool_calls'][0]['id'])

    def test_machine_output_and_raw_prompts(self):
        for fmt in ('json', {'type': 'object'}):
            result = chat.ollama_chat_to_native(dict(model=self.model, messages=[self.user], format=fmt),
                                                self.model, 4096)
            self.assertEqual(result['messages'], [self.user])
        self.assertEqual(self.request([self.user], response_format={'type': 'json_object'})['messages'], [self.user])
        result = chat.ollama_raw_to_native(dict(model=self.model, raw=True, prompt='exact'), self.model, 4096)
        self.assertEqual(result['prompt'], 'exact')
        self.assertNotIn('messages', result)

    def test_roleplay_retains_cap_and_one_system_message(self):
        self.model = chat.MODEL_RP
        result = self.request([self.user, {'role': 'system', 'content': 'Stay in character.'}], max_tokens=9000)
        self.assertEqual(result['max_tokens'], 4096)
        self.assertEqual([m['role'] for m in result['messages']], ['system', 'user'])
        self.assertIn('Stay in character.', result['messages'][0]['content'])
