import unittest

from tv_discovery import merge


class Discovery(unittest.TestCase):
    def test_merge_and_reject_outside_lan(self):
        ip = "192.0.2.42"
        cast = {"ip": ip, "type": "_googlecast", "port": 8009, "cast_id": "one"}
        other = {"ip": ip, "type": "_androidtvremote2", "port": 6466}
        profile = {"tv": {"ip": ip, "cast_id": "one"}}
        rows = merge([cast, other, dict(cast, ip="192.168.1.1")], profile)["devices"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(len(rows[0]["services"]), 2)
        self.assertEqual(rows[0]["device"], "tv")
        self.assertFalse(merge([], profile)["devices"][0]["observed"])
        conflict = merge([dict(cast, cast_id="two")], profile)["devices"][0]
        self.assertTrue(conflict["identity_conflict"])
        self.assertNotIn("device", conflict)
